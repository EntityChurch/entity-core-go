package follow

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/continuation"
	"go.entitychurch.org/entity-core-go/ext/inbox"
	"go.entitychurch.org/entity-core-go/ext/revision"
	"go.entitychurch.org/entity-core-go/ext/subscription"
)

// The reference: a folder kept the same on N peers by standing follows
// alone (APP-CONVENTION-FILES F-11, EXTENSION-REVISION §6.3). It drives
// REVISION 3.18 §11.2a's REV-THREE-PEERS-CONVERGE at five peers, and the main
// arm of REV-DELETE-TRAVELS; it does not report the orders it drew, and the
// latter's fetch-diff + tree:merge control is not driven here. Every peer
// follows every other; nothing else moves a record between them. Each peer
// is the stack entity-peer runs for this road — the root tracker, the
// auto-versioner, revision, subscription, inbox and continuation — over
// real TCP.

const folder = "files/f1/"

type meshPeer struct {
	name string
	p    *peer.Peer
	kp   crypto.Keypair
	cs   store.ContentStore
	li   store.LocationIndex
	// admin is a root this peer signs for the test's own writes: tree put
	// and get on the folder, and revision config and status.
	admin, adminSig entity.Entity
	follows         []*Follow
	// trace is every change to the folder at this peer, in the order its
	// sync hooks saw them: the forensic record K5 prints for a lost write.
	trace *treeTrace
}

// treeTrace records each change under the folder: path, the value it
// replaced, the value bound, and the operation that bound it.
type treeTrace struct {
	mu     sync.Mutex
	events []traceEvent
}

type traceEvent struct {
	at         time.Time
	path       string
	prev, next hash.Hash
	op         string
}

func (r *treeTrace) OnTreeChange(evt store.TreeChangeEvent) *store.ConsumerResult {
	i := strings.Index(evt.Path, "/"+folder)
	if i < 0 {
		return nil
	}
	op := "?"
	if c := evt.Context; c != nil {
		op = c.HandlerPattern + ":" + c.Operation
	}
	r.mu.Lock()
	r.events = append(r.events, traceEvent{time.Now(), evt.Path[i+1+len(folder):], evt.PreviousHash, evt.Hash, op})
	r.mu.Unlock()
	return nil
}

// at is every recorded change at path, in order.
func (r *treeTrace) at(path string) []traceEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []traceEvent
	for _, e := range r.events {
		if e.path == path {
			out = append(out, e)
		}
	}
	return out
}

func newMeshPeer(t *testing.T, name string, extra ...peer.Option) *meshPeer {
	t.Helper()
	return newMeshPeerOn(t, name, store.NewMemoryContentStore(), store.NewMemoryLocationIndex(), extra...)
}

// newMeshPeerOn is newMeshPeer over the stores given.
func newMeshPeerOn(t *testing.T, name string, cs store.ContentStore, li store.LocationIndex, extra ...peer.Option) *meshPeer {
	t.Helper()
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	rt := tree.NewRootTracker(cs, "", nil)
	av := revision.NewAutoVersioner(cs, rt, nil)
	engine := subscription.NewEngine(cs, li, nil)
	revH := revision.NewHandler()
	revH.SetAutoVersioner(av)
	engineCtx, cancelEngine := context.WithCancel(context.Background())
	trace := &treeTrace{}

	p, err := peer.New(append([]peer.Option{
		peer.WithIdentity(kp),
		peer.WithListenAddr("127.0.0.1:0"),
		peer.WithStore(cs),
		peer.WithLocationIndex(li),
		peer.WithConnectionGrants(peer.OpenAccessGrants()),
		peer.WithRootTracker(rt),
		// First, so it records each change before a later hook waits.
		peer.WithNamedSyncHook("test/trace", trace.OnTreeChange),
		peer.WithNamedSyncHook("tree/root-tracker", rt.OnTreeChange),
		peer.WithNamedSyncHook("revision/auto-version", av.OnTreeChange),
		peer.WithNamedSyncHook("subscription/notification", engine.OnTreeChange),
		peer.WithHandler("system/inbox", inbox.NewHandler()),
		peer.WithHandler("system/continuation", continuation.NewHandler()),
		peer.WithHandler("system/subscription", subscription.NewHandler(engine)),
		peer.WithHandler("system/revision", revH),
	}, extra...)...)
	if err != nil {
		t.Fatalf("[%s] peer.New: %v", name, err)
	}
	rt.SetLocalPeerID(string(p.PeerID()), p.Identity().ContentHash)
	rt.SetLocationIndex(p.LocationIndex())
	rt.Load()
	av.SetLocalPeerID(string(p.PeerID()), p.Identity().ContentHash)
	av.SetLocationIndex(p.LocationIndex())
	av.Load()
	engine.SetLocationIndex(p.LocationIndex())
	engine.Deliver = subscription.MakeDeliveryFunc(p.Keypair(), p.Identity(), p.Store(), p.LocationIndex(), p.Dispatcher())
	engine.Load(p.PeerID())
	engine.StartDelivery(engineCtx)

	listenCtx, cancelListen := context.WithCancel(context.Background())
	ready := make(chan struct{})
	go func() { _ = p.ListenReady(listenCtx, ready) }()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatalf("[%s] listener not ready", name)
	}
	t.Cleanup(func() {
		cancelListen()
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = engine.Stop(stopCtx)
		cancelEngine()
		_ = p.Close()
	})

	m := &meshPeer{name: name, p: p, kp: kp, cs: p.Store(), li: p.LocationIndex(), trace: trace}
	local := "/" + string(p.PeerID()) + "/"
	m.admin, m.adminSig, err = mintRoot(p, p.Identity().ContentHash, []types.GrantEntry{
		{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{local + folder + "*"}},
			Operations: types.CapabilityScope{Include: []string{"get", "put"}},
		},
		{
			Handlers:   types.CapabilityScope{Include: []string{"system/revision"}},
			Resources:  types.CapabilityScope{Include: []string{local + folder, local + folder + "*"}},
			Operations: types.CapabilityScope{Include: []string{"config", "status"}},
		},
	})
	if err != nil {
		t.Fatalf("[%s] admin root: %v", name, err)
	}
	return m
}

func (m *meshPeer) exec(t *testing.T, uri, op string, params entity.Entity, resource *types.ResourceTarget) (uint, cbor.RawMessage) {
	t.Helper()
	env, err := protocol.CreateAuthenticatedExecute(m.kp, m.p.Identity(), m.admin,
		fmt.Sprintf("mesh-%s-%d", op, time.Now().UnixNano()), uri, op, params, resource)
	if err != nil {
		t.Fatal(err)
	}
	env.Include(m.adminSig)
	resp, err := m.p.Dispatcher().DispatchLocalEnvelope(context.Background(), env)
	if err != nil {
		t.Fatalf("[%s] %s %s: %v", m.name, uri, op, err)
	}
	rd, err := types.ExecuteResponseDataFromEntity(resp.Root)
	if err != nil {
		t.Fatal(err)
	}
	var res entity.Entity
	if len(rd.Result) > 0 {
		_ = ecf.Decode(rd.Result, &res)
	}
	return rd.Status, res.Data
}

// autoVersion turns auto-versioning on for the folder: every write is a
// version (F-11's versions attachment).
func (m *meshPeer) autoVersion(t *testing.T) {
	t.Helper()
	on := true
	params, err := types.RevisionConfigParamsData{
		Name:   "folder",
		Action: "set",
		Config: &types.RevisionConfigData{Prefix: folder, AutoVersion: &on},
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if st, res := m.exec(t, "system/revision", "config", params, &types.ResourceTarget{Targets: []string{folder}}); st != 200 {
		t.Fatalf("[%s] revision config answered %d %s", m.name, st, errorCode(res))
	}
}

// file is a person's file: a file-bundle entry (APP-CONVENTION-FILES A14-1).
// The bytes are not this test's subject (F-14); content names them.
// meshRule is a .merge-rule record with one entry for every path.
func meshRule(strategy, deletion string) entity.Entity {
	raw, _ := ecf.Encode(map[string]any{"rules": []any{map[string]any{"pattern": "*", "strategy": strategy, "deletion_resolution": deletion}}})
	e, err := entity.NewEntity(types.TypeRevisionMergeRule, cbor.RawMessage(raw))
	if err != nil {
		panic(err)
	}
	return e
}

func file(text string) entity.Entity {
	rawText, _ := ecf.Encode([]byte(text))
	blob, err := entity.NewEntity("app/files/test-bytes", cbor.RawMessage(rawText))
	if err != nil {
		panic(err)
	}
	raw, _ := ecf.Encode(map[string]any{"content": blob.ContentHash})
	e, _ := entity.NewEntity("app/file-bundle/file", cbor.RawMessage(raw))
	return e
}

func (m *meshPeer) put(t *testing.T, name string, e *entity.Entity) {
	t.Helper()
	params, resource, err := tree.CreatePutRequest(folder+name, e)
	if err != nil {
		t.Fatal(err)
	}
	if st, res := m.exec(t, "system/tree", "put", params, resource); st != 200 {
		t.Fatalf("[%s] put %s answered %d %s", m.name, name, st, errorCode(res))
	}
}

// remove unbinds name (a put with no entity, core §3.9); auto-versioning
// records the delete as the deletion marker. A path not bound here answers
// 404, and that is reported as false, not as a failure.
func (m *meshPeer) remove(t *testing.T, name string) bool {
	t.Helper()
	params, resource, err := tree.CreatePutRequest(folder+name, nil)
	if err != nil {
		t.Fatal(err)
	}
	st, res := m.exec(t, "system/tree", "put", params, resource)
	switch st {
	case 200:
		return true
	case 404:
		return false
	}
	t.Fatalf("[%s] remove %s answered %d %s", m.name, name, st, errorCode(res))
	return false
}

// files is the folder as this peer holds it: name → record hash.
func (m *meshPeer) files() map[string]hash.Hash {
	pre := "/" + string(m.p.PeerID()) + "/" + folder
	out := map[string]hash.Hash{}
	for _, e := range m.li.List(pre) {
		out[strings.TrimPrefix(e.Path, pre)] = e.Hash
	}
	return out
}

// conflicts is every open conflict this peer records for the folder, by
// path in the folder. They are peer-local (REVISION §2.2).
func (m *meshPeer) conflicts() map[string]types.RevisionConflictData {
	pre := "/" + string(m.p.PeerID()) + "/system/revision/" + revision.PrefixHash("/"+string(m.p.PeerID())+"/"+folder) + "/conflicts/"
	out := map[string]types.RevisionConflictData{}
	for _, e := range m.li.List(pre) {
		ent, ok := m.cs.Get(e.Hash)
		if !ok {
			continue
		}
		if c, err := types.RevisionConflictDataFromEntity(ent); err == nil {
			out[strings.TrimPrefix(e.Path, pre)] = c
		}
	}
	return out
}

// conflictChain is the conflict this peer records open at path and every
// conflict it superseded there, newest first (REVISION §2.2, stacking
// conflicts: the prior entity stays in the content store).
func (m *meshPeer) conflictChain(path string) []types.RevisionConflictData {
	var out []types.RevisionConflictData
	cf, ok := m.conflicts()[path]
	for seen := 0; ok && seen < 1000; seen++ {
		out = append(out, cf)
		if cf.Supersedes.IsZero() {
			break
		}
		ent, held := m.cs.Get(cf.Supersedes)
		if !held {
			break
		}
		next, err := types.RevisionConflictDataFromEntity(ent)
		if err != nil {
			break
		}
		cf = next
	}
	return out
}

func (m *meshPeer) head() hash.Hash {
	h, _ := m.li.Get("/" + string(m.p.PeerID()) + "/system/revision/" + revision.PrefixHash("/"+string(m.p.PeerID())+"/"+folder) + "/head")
	return h
}

func describe(f map[string]hash.Hash) string {
	var names []string
	for n, h := range f {
		names = append(names, n+"="+h.String()[:16])
	}
	sort.Strings(names)
	return strings.Join(names, " ")
}

// converged waits until every peer holds the same files and the same head,
// and the predicate holds of those files.
func converged(t *testing.T, peers []*meshPeer, what string, ok func(map[string]hash.Hash) bool) map[string]hash.Hash {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		first := peers[0].files()
		same := ok(first)
		h0 := peers[0].head()
		for _, m := range peers[1:] {
			if describe(m.files()) != describe(first) || m.head() != h0 {
				same = false
			}
		}
		if same && !h0.IsZero() {
			return first
		}
		if time.Now().After(deadline) {
			for _, m := range peers {
				t.Logf("[%s] head %s files %s", m.name, m.head(), describe(m.files()))
			}
			t.Fatalf("%s: the mesh did not converge in 20s", what)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func buildMesh(t *testing.T, n int) []*meshPeer {
	t.Helper()
	peers := make([]*meshPeer, n)
	for i := range peers {
		peers[i] = newMeshPeer(t, fmt.Sprintf("p%d", i))
		t.Logf("%s = %s", peers[i].name, peers[i].p.PeerID())
	}
	wireMesh(t, peers)
	return peers
}

// wireMesh has every peer follow every other on the folder, auto-versioned.
func wireMesh(t *testing.T, peers []*meshPeer) {
	t.Helper()
	for _, a := range peers {
		for _, b := range peers {
			if a != b {
				if err := a.p.RegisterRemote(b.p.PeerID(), b.p.Addr().String()); err != nil {
					t.Fatal(err)
				}
			}
		}
		a.autoVersion(t)
	}
	ctx := context.Background()
	for _, a := range peers {
		for _, b := range peers {
			if a == b {
				continue
			}
			f, err := Start(ctx, a.p, Spec{
				Name:               "f1-" + b.name,
				Prefix:             folder,
				Remote:             b.p.PeerID(),
				Strategy:           "keep-both",
				DeletionResolution: "preserve-on-conflict",
			})
			if err != nil {
				t.Fatalf("[%s] follow %s: %v", a.name, b.name, err)
			}
			a.follows = append(a.follows, f)
		}
	}
}

// TestMesh_AFolderIsKeptTheSameOnFivePeersByStandingFollowsAlone is the
// reference for the standing leg: an edit, a delete, and two edits of one
// file made apart each reach every peer, and every peer ends at one head.
func TestMesh_AFolderIsKeptTheSameOnFivePeersByStandingFollowsAlone(t *testing.T) {
	peers := buildMesh(t, 5)

	// The folder's rule, keep-both, travels first. The follows pass it per
	// call too, which 3.21 reads; under per-file a follow carries no per-call
	// value (§5), and the rule record is how a folder says keep-both.
	rule := meshRule("keep-both", "preserve-on-conflict")
	peers[0].put(t, ".merge-rule", &rule)
	converged(t, peers, "the folder's rule", func(f map[string]hash.Hash) bool { return f[".merge-rule"] == rule.ContentHash })

	// An edit on one peer reaches every peer.
	a := file("alpha")
	peers[0].put(t, "a.txt", &a)
	converged(t, peers, "an edit on p0", func(f map[string]hash.Hash) bool { return f["a.txt"] == a.ContentHash })

	// An edit of an edit.
	a2 := file("alpha, edited")
	peers[3].put(t, "a.txt", &a2)
	converged(t, peers, "a re-edit on p3", func(f map[string]hash.Hash) bool { return f["a.txt"] == a2.ContentHash })

	// A delete travels: no peer brings the file back.
	peers[2].put(t, "a.txt", nil)
	converged(t, peers, "a delete on p2", func(f map[string]hash.Hash) bool { _, held := f["a.txt"]; return !held })

	// Two peers edit one file apart. keep-both keeps both on every peer.
	b1, b4 := file("beta from p1"), file("beta from p4")
	peers[1].put(t, "b.txt", &b1)
	peers[4].put(t, "b.txt", &b4)
	got := converged(t, peers, "two edits apart", func(f map[string]hash.Hash) bool {
		seen := map[hash.Hash]bool{}
		for _, h := range f {
			seen[h] = true
		}
		return seen[b1.ContentHash] && seen[b4.ContentHash]
	})
	for n, h := range got {
		t.Logf("after two edits apart: %q = %s (b1 %v, b4 %v)", n, h, h == b1.ContentHash, h == b4.ContentHash)
	}
}

// TestFollow_StopUnsubscribesOnTheRemoteAsTheHostsOwnAct: Stop's unsubscribe
// is the host's act, dispatched as the peer's own (arch -11-o G-11o-1 named it
// REVISION's code sending around the outbound gate; it was peer.RemoteExecute).
// The remote answers it 200 and the continuation is unbound.
// Mutation: drop PeerOwnAct from Stop's request → 403 no principal at this
// peer, red.
func TestFollow_StopUnsubscribesOnTheRemoteAsTheHostsOwnAct(t *testing.T) {
	peers := buildMesh(t, 2)
	f := peers[0].follows[0]
	if err := f.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if _, held := peers[0].li.Get(f.InboxPath); held {
		t.Fatalf("the continuation is still bound at %s after Stop", f.InboxPath)
	}
}
