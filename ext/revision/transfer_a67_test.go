package revision

// REVISION transfer under core -L Amendment 3 and A-67 DRAFT 3 Amendment 1
// (entity-core-protocol PROPOSAL-POST-0.8.3.33-L-A-HASH-THE-CALLER-NAMES-IS-AUTHORITY-TO-NOTHING
// §10; entity-system-architecture
// PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ
// §13): client-mode fetch writes the remote-tracking reference after the
// whole trie, the reference is an anchor, and the transfer never skips a node
// held for someone else.

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// revPair is a follower (local) whose outbound EXECUTEs reach a leader
// (remote) in-process. wrap, when set, sees every outbound call and may
// rewrite the answer.
type revPair struct {
	h, remoteH    *Handler
	local, remote *handler.HandlerContext
	wrap          func(op string, params entity.Entity, resp *handler.Response) *handler.Response
}

func newRevPair(t *testing.T) *revPair {
	t.Helper()
	p := &revPair{h: NewHandler(), remoteH: NewHandler(), local: newTestContext(), remote: newTestContext()}
	p.local.Execute = func(ctx context.Context, uri, op string, params entity.Entity, _ ...handler.ExecuteOption) (*handler.Response, error) {
		resp, err := p.remoteH.Handle(ctx, &handler.Request{Operation: op, Params: params, Context: p.remote})
		if err == nil && p.wrap != nil {
			resp = p.wrap(op, params, resp)
		}
		return resp, err
	}
	return p
}

func (p *revPair) remoteID() string { return string(p.remote.LocalPeerID) }

func (p *revPair) do(t *testing.T, hh *Handler, hctx *handler.HandlerContext, op string, params any) *handler.Response {
	t.Helper()
	resp, err := hh.Handle(context.Background(), makeRequest(t, hctx, op, params))
	if err != nil {
		t.Fatalf("%s: %v", op, err)
	}
	return resp
}

func (p *revPair) commitRemote(t *testing.T) hash.Hash {
	t.Helper()
	resp := p.do(t, p.remoteH, p.remote, "commit", types.RevisionCommitParamsData{Prefix: "data/"})
	if resp.Status != 200 {
		t.Fatalf("remote commit: %d", resp.Status)
	}
	res, err := types.RevisionCommitResultDataFromEntity(resp.Result)
	if err != nil {
		t.Fatal(err)
	}
	return res.Version
}

func (p *revPair) fetch(t *testing.T) *handler.Response {
	t.Helper()
	return p.do(t, p.h, p.local, "fetch", types.RevisionFetchParamsData{
		Prefix: "data/", RemotePrefix: "/" + p.remoteID() + "/data/", Remote: p.remoteID(),
	})
}

func (p *revPair) remoteRef(t *testing.T) (hash.Hash, bool) {
	t.Helper()
	return p.local.LocationIndex.Get(remotePath(testPH(p.local, "data/"), p.remoteID()))
}

// TestFetchClient_WritesTheRemoteReferenceAfterTheWholeTrie — §13.1's `fetch`
// row: with `remote` set, fetch runs on the follower, receives the version's
// whole trie, writes remotes/{peer_id} to the received head, and merges
// nothing. It is REVISION 3.18's REV-FOLLOW-BINDS-NOTHING, whose last arm,
// a later merge of the pointer's version succeeding, closes it.
func TestFetchClient_WritesTheRemoteReferenceAfterTheWholeTrie(t *testing.T) {
	p := newRevPair(t)
	leaf := storeEntity(t, p.remote, "data/deep/er/leaf", "test/document", map[string]string{"k": "v"})
	storeEntity(t, p.remote, "data/top", "test/document", map[string]string{"k": "t"})
	head := p.commitRemote(t)

	resp := p.fetch(t)
	if resp.Status != 200 {
		t.Fatalf("client-mode fetch: %d %s", resp.Status, errCode(t, resp))
	}
	ref, ok := p.remoteRef(t)
	if !ok || ref != head {
		t.Fatalf("remotes/{peer} = %v (bound %v), want the remote head", ref, ok)
	}
	if !p.local.Store.Has(leaf) {
		t.Error("the reference was written while a leaf of its version's trie is not here")
	}
	if _, bound := p.local.LocationIndex.Get(headPath(testPH(p.local, "data/"))); bound {
		t.Error("client-mode fetch merged: the local head moved")
	}
	if _, bound := p.local.LocationIndex.Get("data/top"); bound {
		t.Error("client-mode fetch bound content into the local prefix")
	}
	root, _ := unwrapEnvelope(t, resp)
	var fr types.RevisionFetchResultData
	if err := ecf.Decode(root.Data, &fr); err != nil || fr.Head != head {
		t.Errorf("client-mode fetch answers head %v (%v), want the received head", fr.Head, err)
	}
	// REV-FOLLOW-BINDS-NOTHING: going in later is a merge of the pointer's version.
	mr := p.do(t, p.h, p.local, "merge", types.RevisionMergeParamsData{Prefix: "data/", RemoteVersion: ref})
	if mr.Status != 200 {
		t.Fatalf("a merge of the remote pointer's version answered %d %s", mr.Status, errCode(t, mr))
	}
	if h, _ := p.local.LocationIndex.Get(headPath(testPH(p.local, "data/"))); h != head {
		t.Errorf("after merging the pointer's version head is %v, want %v", h, head)
	}
}

// TestFetchClient_AnIncompleteTrieWritesNoReference — a reference after a
// partial transfer would make the missing nodes' held copies reachable
// (core -L Amendment 3 item 2). A remote that answers fetch-entities with
// nothing leaves no reference behind.
func TestFetchClient_AnIncompleteTrieWritesNoReference(t *testing.T) {
	p := newRevPair(t)
	storeEntity(t, p.remote, "data/deep/er/leaf", "test/document", map[string]string{"k": "v"})
	p.commitRemote(t)
	p.wrap = func(op string, _ entity.Entity, resp *handler.Response) *handler.Response {
		if op != "fetch-entities" {
			return resp
		}
		r, _ := types.RevisionFetchEntitiesResultData{}.ToEntity()
		env, _ := entity.Envelope{Root: r}.ToEntity()
		return &handler.Response{Status: 200, Result: env}
	}
	if resp := p.fetch(t); resp.Status != 502 {
		t.Fatalf("fetch whose trie never arrives: %d, want 502", resp.Status)
	}
	if _, ok := p.remoteRef(t); ok {
		t.Error("a remote-tracking reference was written before its version's trie was received")
	}
}

// TestFetch_WithoutRemoteIsTheResponderAndWritesNothing — without `remote`,
// fetch is the responder, unchanged: it answers its own DAG and writes no
// reference.
func TestFetch_WithoutRemoteIsTheResponderAndWritesNothing(t *testing.T) {
	p := newRevPair(t)
	storeEntity(t, p.remote, "data/a", "test/document", map[string]string{"k": "v"})
	head := p.commitRemote(t)
	resp := p.do(t, p.remoteH, p.remote, "fetch", types.RevisionFetchParamsData{Prefix: "data/"})
	if resp.Status != 200 {
		t.Fatalf("responder fetch: %d", resp.Status)
	}
	root, _ := unwrapEnvelope(t, resp)
	var fr types.RevisionFetchResultData
	if err := ecf.Decode(root.Data, &fr); err != nil || fr.Head != head {
		t.Fatalf("responder fetch head %v (%v), want %v", fr.Head, err, head)
	}
	if n := len(p.remote.LocationIndex.List("system/revision/" + testPH(p.remote, "data/") + "/remotes/")); n != 0 {
		t.Errorf("responder fetch wrote %d remote-tracking references", n)
	}
}

// TestFetchClient_RemoteIsOneSegment — `remote` names exactly one reference.
func TestFetchClient_RemoteIsOneSegment(t *testing.T) {
	p := newRevPair(t)
	for _, bad := range []string{"..", "a/../../head", "."} {
		resp := p.do(t, p.h, p.local, "fetch", types.RevisionFetchParamsData{Prefix: "data/", Remote: bad})
		if resp.Status != 400 {
			t.Errorf("fetch remote=%q: %d, want 400", bad, resp.Status)
		}
	}
}

// foreignRoot commits other/ on the follower — other/secret, a principal
// other than the caller's — and returns its version's trie root and the
// secret's hash. The caller (dataReaderCap) may not read other/.
func (p *revPair) foreignRoot(t *testing.T) (root, secret hash.Hash) {
	t.Helper()
	secret = storeEntity(t, p.local, "other/secret", "test/document", map[string]string{"c": "never the caller's"})
	resp := p.do(t, p.h, p.local, "commit", types.RevisionCommitParamsData{Prefix: "other/"})
	if resp.Status != 200 {
		t.Fatalf("commit other/: %d", resp.Status)
	}
	res, _ := types.RevisionCommitResultDataFromEntity(resp.Result)
	v, ok := loadVersion(p.local, res.Version)
	if !ok {
		t.Fatal("other/'s version not held")
	}
	return v.Root, secret
}

// evilVersion is a version entry naming root, with no parents.
func evilVersion(t *testing.T, root hash.Hash) entity.Entity {
	t.Helper()
	e, err := types.RevisionEntryData{Root: root, Parents: []hash.Hash{}}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// TestPull_AHeldNodeOfAnotherPrincipalIsFetchedNeverSkipped — §13.3 row 2:
// a remote whose version names a root held here for another principal. The
// follower asks the remote for that root (it is fetched, not skipped); the
// remote does not hold it, so the pull fails, and nothing of the other
// principal's is bound or referenced. Without the row, the follower finds
// the root in its own store, binds data/secret, and points a reference at
// a version that reaches other/'s trie.
func TestPull_AHeldNodeOfAnotherPrincipalIsFetchedNeverSkipped(t *testing.T) {
	for _, op := range []string{"pull", "fetch"} {
		t.Run(op, func(t *testing.T) {
			p := newRevPair(t)
			root, _ := p.foreignRoot(t)
			p.local.CallerCapability = dataReaderCap(t)
			evil := evilVersion(t, root)
			var asked []hash.Hash
			p.wrap = func(o string, params entity.Entity, resp *handler.Response) *handler.Response {
				switch o {
				case "fetch":
					r, _ := types.RevisionFetchResultData{Head: evil.ContentHash, Versions: []hash.Hash{evil.ContentHash}}.ToEntity()
					env, _ := entity.Envelope{Root: r, Included: map[hash.Hash]entity.Entity{evil.ContentHash: evil}}.ToEntity()
					return &handler.Response{Status: 200, Result: env}
				case "fetch-entities":
					fe, _ := types.RevisionFetchEntitiesParamsDataFromEntity(params)
					asked = append(asked, fe.Hashes...)
				}
				return resp
			}
			var resp *handler.Response
			if op == "pull" {
				resp = p.do(t, p.h, p.local, "pull", types.RevisionPullParamsData{Prefix: "data/", Remote: p.remoteID()})
			} else {
				resp = p.fetch(t)
			}
			fetched := false
			for _, h := range asked {
				fetched = fetched || h == root
			}
			if !fetched {
				t.Error("the root held here for another principal was skipped, not fetched")
			}
			if resp.Status == 200 {
				t.Errorf("%s of a version rooted in another principal's trie answered 200", op)
			}
			if _, bound := p.local.LocationIndex.Get("data/secret"); bound {
				t.Error("the other principal's binding was bound under data/")
			}
			if _, ok := p.remoteRef(t); ok {
				t.Error("a remote-tracking reference now reaches the other principal's trie")
			}
		})
	}
}

// TestPull_AHeldNodeIsReReceivedWhenTheRemoteHoldsIt — the same root, at a
// remote that really holds it: the follower fetches it (re-receiving is
// idempotent), and the pull succeeds. The remote proved it holds the bytes.
func TestPull_AHeldNodeIsReReceivedWhenTheRemoteHoldsIt(t *testing.T) {
	p := newRevPair(t)
	p.local.CallerCapability = dataReaderCap(t)
	shared := storeEntity(t, p.remote, "data/shared", "test/document", map[string]string{"c": "both hold this"})
	p.commitRemote(t)
	// The follower holds the same entity, bound under other/ (not readable
	// to the caller).
	storeEntity(t, p.local, "other/shared", "test/document", map[string]string{"c": "both hold this"})
	var asked []hash.Hash
	p.wrap = func(o string, params entity.Entity, resp *handler.Response) *handler.Response {
		if o == "fetch-entities" {
			fe, _ := types.RevisionFetchEntitiesParamsDataFromEntity(params)
			asked = append(asked, fe.Hashes...)
		}
		return resp
	}
	resp := p.do(t, p.h, p.local, "pull", types.RevisionPullParamsData{Prefix: "data/", Remote: p.remoteID()})
	if resp.Status != 200 {
		t.Fatalf("pull: %d %s", resp.Status, errCode(t, resp))
	}
	fetched := false
	for _, h := range asked {
		fetched = fetched || h == shared
	}
	if !fetched {
		t.Error("a leaf held here only for another principal was skipped, not fetched")
	}
	if got, ok := p.local.LocationIndex.Get("data/shared"); !ok || got != shared {
		t.Error("the pull did not bind what it received")
	}
}

// TestMergeSupplied_ARootHeldForAnotherPrincipalAnswersAsNotHeld — a merge
// of a SUPPLIED version (as a pull's merge is) whose root is held here for
// another principal and not supplied: the same answer as a version whose
// root is not held at all, and nothing of the other principal's bound (core
// -L Amendment 3 items 2 and 5). It drove a REVISION merge source_envelope
// until A-67 §14.1 ruled that merge has none.
func TestMergeSupplied_ARootHeldForAnotherPrincipalAnswersAsNotHeld(t *testing.T) {
	p := newRevPair(t)
	root, _ := p.foreignRoot(t)
	p.local.CallerCapability = dataReaderCap(t)
	absentRoot, _ := entity.NewEntity(types.TypeTreeSnapshotNode, []byte{0x80})
	merge := func(v entity.Entity) *handler.Response {
		if _, err := p.local.Store.Put(v); err != nil {
			t.Fatal(err)
		}
		resp, err := p.h.merge(context.Background(), makeRequest(t, p.local, "merge", suppliedMerge("data/", v.ContentHash)), supplied{v.ContentHash: {}})
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	held := merge(evilVersion(t, root))
	notHeld := merge(evilVersion(t, absentRoot.ContentHash))
	if a, b := revShape(held, root), revShape(notHeld, absentRoot.ContentHash); a != b {
		t.Errorf("root held for another answers %q, root not held answers %q: must be identical", a, b)
	}
	if held.Status != 404 {
		t.Errorf("merge of a supplied version rooted in another principal's trie: %d, want 404", held.Status)
	}
	if _, bound := p.local.LocationIndex.Get("data/secret"); bound {
		t.Error("the other principal's binding was bound under data/")
	}
}

// TestPull_AcrossPagesReachesTheSameHeadAsAShortPull — H-12, check
// REV-PULL-PAGES: a history longer than one page pulls to the same head as a
// short one. The two sides share a base, then diverge: the remote commits
// three versions that do not touch f, the follower edits f. A pull that read
// only its first page (depth 1) would not reach the base, merge against an
// empty one, and report f as a conflict; reading every page finds the base,
// keeps the follower's f, and merges cleanly — as a pull with no depth does.
func TestPull_AcrossPagesReachesTheSameHeadAsAShortPull(t *testing.T) {
	type outcome struct {
		status    string
		conflicts int
		f         hash.Hash
		g3        bool
		fetches   int
	}
	run := func(t *testing.T, depth *uint64) outcome {
		p := newRevPair(t)
		fetches := 0
		p.wrap = func(op string, _ entity.Entity, resp *handler.Response) *handler.Response {
			if op == "fetch" {
				fetches++
			}
			return resp
		}
		pull := func() *handler.Response {
			return p.do(t, p.h, p.local, "pull", types.RevisionPullParamsData{
				Prefix: "data/", RemotePrefix: "/" + p.remoteID() + "/data/", Remote: p.remoteID(), Depth: depth,
			})
		}
		storeEntity(t, p.remote, "data/f", "test/document", map[string]string{"k": "base"})
		p.commitRemote(t)
		if r := pull(); r.Status != 200 {
			t.Fatalf("base pull: %d %s", r.Status, errCode(t, r))
		}
		for i, name := range []string{"data/g1", "data/g2", "data/g3"} {
			storeEntity(t, p.remote, name, "test/document", map[string]int{"n": i})
			p.commitRemote(t)
		}
		mine := storeEntity(t, p.local, "data/f", "test/document", map[string]string{"k": "the follower's edit"})
		if r := p.do(t, p.h, p.local, "commit", types.RevisionCommitParamsData{Prefix: "data/"}); r.Status != 200 {
			t.Fatalf("follower commit: %d", r.Status)
		}
		fetches = 0
		r := pull()
		if r.Status != 200 {
			t.Fatalf("pull: %d %s", r.Status, errCode(t, r))
		}
		res, err := types.RevisionMergeResultDataFromEntity(r.Result)
		if err != nil {
			t.Fatal(err)
		}
		f, _ := p.local.LocationIndex.Get("data/f")
		_, g3 := p.local.LocationIndex.Get("data/g3")
		if f != mine {
			t.Errorf("data/f is not the follower's edit")
		}
		return outcome{status: res.Status, conflicts: len(res.Conflicts), f: f, g3: g3, fetches: fetches}
	}
	one := uint64(1)
	short := run(t, nil)
	paged := run(t, &one)
	if short.status != "merged" || short.conflicts != 0 || !short.g3 {
		t.Fatalf("control: a one-page pull: %+v, want merged, no conflicts, g3 bound", short)
	}
	if paged.fetches < 2 {
		t.Errorf("a depth-1 pull of a 4-version history fetched %d page(s), want every page", paged.fetches)
	}
	if paged.status != short.status || paged.conflicts != short.conflicts || paged.g3 != short.g3 || paged.f != short.f {
		t.Errorf("paged pull %+v differs from the one-page pull %+v", paged, short)
	}
}

// dataReaderCap may run revision operations on data/ and `get`/`put` there.
func dataReaderCap(t *testing.T) entity.Entity {
	t.Helper()
	capEnt, err := types.CapabilityTokenData{Grants: []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/revision"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
		Resources:  types.CapabilityScope{Include: []string{"data/*"}},
	}, {
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Operations: types.CapabilityScope{Include: []string{"get", "put"}},
		Resources:  types.CapabilityScope{Include: []string{"data/*"}},
	}}, CreatedAt: 1002}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return capEnt
}

// TestFetchThenMerge_TheFetchedHeadIsAdmittedWithNothingCarried — §13.3 row
// 1: `fetch` then `merge` of the fetched head is admitted, with nothing
// carried between the two, because the fetch wrote the remote-tracking
// reference and the reference is an anchor. Control: the same merge with the
// reference removed answers as a version not held.
func TestFetchThenMerge_TheFetchedHeadIsAdmittedWithNothingCarried(t *testing.T) {
	for _, keepRef := range []bool{true, false} {
		name := map[bool]string{true: "with the reference", false: "control: reference removed"}[keepRef]
		t.Run(name, func(t *testing.T) {
			p := newRevPair(t)
			p.local.CallerCapability = dataReaderCap(t)
			want := storeEntity(t, p.remote, "data/a", "test/document", map[string]string{"k": "v"})
			head := p.commitRemote(t)
			if resp := p.fetch(t); resp.Status != 200 {
				t.Fatalf("fetch: %d %s", resp.Status, errCode(t, resp))
			}
			if !keepRef {
				p.local.LocationIndex.Remove(remotePath(testPH(p.local, "data/"), p.remoteID()))
			}
			resp := p.do(t, p.h, p.local, "merge", types.RevisionMergeParamsData{Prefix: "data/", RemoteVersion: head})
			got, bound := p.local.LocationIndex.Get("data/a")
			if keepRef {
				if resp.Status != 200 || !bound || got != want {
					t.Fatalf("merge of the fetched head: %d %s, data/a bound=%v", resp.Status, errCode(t, resp), bound)
				}
				return
			}
			if resp.Status != 404 || bound {
				t.Fatalf("merge of a version no reference reaches: %d, data/a bound=%v; want 404, nothing bound", resp.Status, bound)
			}
		})
	}
}

// revisionOpsCap grants the given REVISION operations and tree get/put over
// data/*.
func revisionOpsCap(t *testing.T, ops ...string) entity.Entity {
	t.Helper()
	capEnt, err := types.CapabilityTokenData{Grants: []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/revision"}},
		Operations: types.CapabilityScope{Include: ops},
		Resources:  types.CapabilityScope{Include: []string{"data/*"}},
	}, {
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Operations: types.CapabilityScope{Include: []string{"get", "put"}},
		Resources:  types.CapabilityScope{Include: []string{"data/*"}},
	}}, CreatedAt: 1002}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return capEnt
}

// TestFetchClient_IsAuthorizedAsPull — A-67 §14.1, the client-mode fetch row
// (arch -21-r §1.2): a caller holding only `fetch`, a grant to read this
// peer's history, is refused 403 before any outbound act. Checking `fetch`
// let it make this peer dial a third peer and write this peer's reference.
// Control: the same request under `pull` dials and writes the reference.
func TestFetchClient_IsAuthorizedAsPull(t *testing.T) {
	for _, tc := range []struct {
		op     string
		refuse bool
	}{{"fetch", true}, {"pull", false}} {
		p := newRevPair(t)
		storeEntity(t, p.remote, "data/top", "test/document", map[string]string{"k": "t"})
		p.commitRemote(t)
		dialed := false
		inner := p.local.Execute
		p.local.Execute = func(ctx context.Context, uri, op string, params entity.Entity, o ...handler.ExecuteOption) (*handler.Response, error) {
			dialed = true
			return inner(ctx, uri, op, params, o...)
		}
		p.local.CallerCapability = revisionOpsCap(t, tc.op)
		resp := p.fetch(t)
		_, ref := p.remoteRef(t)
		if tc.refuse {
			if resp.Status != 403 || dialed || ref {
				t.Errorf("holding only %s: status %d, dialed %v, reference %v; want 403, no dial, no reference", tc.op, resp.Status, dialed, ref)
			}
			continue
		}
		if resp.Status != 200 || !dialed || !ref {
			t.Errorf("holding %s: status %d, dialed %v, reference %v; want 200 and the reference", tc.op, resp.Status, dialed, ref)
		}
	}
}

// TestFetchClient_RemoteIsAPeerID — the reference is remotes/{peer_id of the
// responder}, never a caller-chosen string (A-67 §14.1).
func TestFetchClient_RemoteIsAPeerID(t *testing.T) {
	p := newRevPair(t)
	resp := p.do(t, p.h, p.local, "fetch", types.RevisionFetchParamsData{Prefix: "data/", Remote: "origin-0"})
	if resp.Status != 400 {
		t.Errorf("fetch remote=origin-0: %d, want 400", resp.Status)
	}
}
