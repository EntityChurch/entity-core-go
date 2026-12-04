//go:build holes

package validate

// The wire half of the open-hole register: the same rows driven against any
// peer, so go, rust and py are measured by one instrument.
//
// WHY A TAGGED TEST AND NOT A CATEGORY. Every row here asserts the behaviour
// the rule requires, and every row is expected to FAIL at some seat today. A
// category would put red rows into the gate and into the conformance register
// (whose check_set_digest keystone pins). A `_test.go` behind the `holes` tag is
// read by neither, and it fails loudly when run, which is the point.
//
// Run:
//
//	HOLES_ADDR=host:port [HOLES_IDENTITY=name] \
//	  go test -tags holes -run TestHoleWire -v ./cmd/internal/validate/
//
// With HOLES_ADDR unset the test FAILS: a hole register that reports nothing
// when it was pointed at nothing would read as "no holes".
//
// Each row prints one verdict: OPEN (the hole is live at this peer), HOLDS (the
// rule holds), or SETUP (a control failed, so the row measured nothing). A row
// whose control fails is never counted as HOLDS.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

type holeVerdict string

const (
	holeOpen  holeVerdict = "OPEN"
	holeHolds holeVerdict = "HOLDS"
	holeSetup holeVerdict = "SETUP"
)

type holeRow struct {
	id, rule string
	verdict  holeVerdict
	detail   string
}

// holeFixture is what every row shares: a private entity bound where the
// narrow caller cannot read it, and helpers to drive under a narrow cap.
type holeFixture struct {
	ctx        context.Context
	c          *PeerClient
	remote     string
	base       string // peer-relative, unique per run
	secret     entity.Entity
	secretPath string
}

func holeRandomMarker(typ string) (entity.Entity, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return entity.Entity{}, err
	}
	raw, err := ecf.Encode(map[string]string{"nonce": hex.EncodeToString(b)})
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(typ, cbor.RawMessage(raw))
}

func (f *holeFixture) abs(p string) string { return "/" + f.remote + "/" + p }

// mint a child of the connection cap carrying one grant.
func (f *holeFixture) mint(g types.GrantEntry) (entity.Entity, entity.Entity, error) {
	return buildAttenuatedChildCap(f.c, g)
}

// exec drives one EXECUTE under a child cap, carrying extras in `included`.
func (f *holeFixture) exec(cap, sig entity.Entity, handlerPath, op string, params entity.Entity, res *types.ResourceTarget, extras map[hash.Hash]entity.Entity) (uint, string, entity.Envelope, types.ExecuteResponseData, error) {
	all := map[hash.Hash]entity.Entity{}
	parent := f.c.CapEntity()
	all[parent.ContentHash] = parent
	for h, e := range extras {
		all[h] = e
	}
	uri := fmt.Sprintf("entity://%s/%s", f.remote, handlerPath)
	env, _, err := f.c.SendExecuteWithCap(f.ctx, uri, op, params, res, cap, sig, all)
	if err != nil {
		return 0, "", env, types.ExecuteResponseData{}, err
	}
	st, code, rd, err := extractStatusAndCode(env)
	return st, code, env, rd, err
}

func TestHoleWire(t *testing.T) {
	addr := os.Getenv("HOLES_ADDR")
	if addr == "" {
		t.Fatal("HOLES_ADDR is unset: this register measured no peer. Set HOLES_ADDR=host:port (and HOLES_IDENTITY if the peer needs one).")
	}
	channel := os.Getenv("HOLES_CHANNEL")
	if channel == "" {
		channel = "ecs"
	}
	if err := UseChannel(channel); err != nil {
		t.Fatalf("channel %q: %v", channel, err)
	}
	var c *PeerClient
	var err error
	if id := os.Getenv("HOLES_IDENTITY"); id != "" {
		c, err = NewPeerClientWithIdentity(addr, id)
	} else {
		c, err = NewPeerClient(addr)
	}
	if err != nil {
		t.Fatalf("connect %s: %v", addr, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := c.Connect(ctx); err != nil {
		t.Fatalf("handshake %s: %v", addr, err)
	}
	defer c.Close()
	for _, hc := range c.PerformHandshake(ctx) {
		if hc.Severity == Fail {
			t.Fatalf("handshake %s: %s", hc.Name, hc.Message)
		}
	}

	run := make([]byte, 4)
	_, _ = rand.Read(run)
	f := &holeFixture{
		ctx:    ctx,
		c:      c,
		remote: string(c.RemotePeerID()),
		base:   "system/validate/holes/" + hex.EncodeToString(run),
	}
	f.secretPath = f.base + "/private/note"
	f.secret, err = holeRandomMarker("system/validate/hole-secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.TreePut(ctx, f.secretPath, f.secret); err != nil {
		t.Fatalf("setup: bind the private note with the connection cap: %v", err)
	}
	defer c.TreeRemove(ctx, f.secretPath)

	rows := []func(*holeFixture) holeRow{
		holeContentGetNamespace,
		holeTreeMergeUnsupplied,
		holeTreeDiffLeakedRoot,
		holeTreePutCASNamesCurrent,
		holeTreeMergeConflictNamesExisting,
		holeSubscribeLeanWithoutGet,
		holeMPeerWildcardExclude,
		holeMPeerWildcardTarget,
	}
	var out []holeRow
	for _, fn := range rows {
		out = append(out, fn(f))
	}

	var b strings.Builder
	fmt.Fprintf(&b, "\nhole register @ %s (peer %s)\n", addr, f.remote)
	for _, r := range out {
		fmt.Fprintf(&b, "  %-6s %-34s %s\n         %s\n", r.verdict, r.id, r.rule, r.detail)
	}
	t.Log(b.String())
	for _, r := range out {
		if r.verdict != holeHolds {
			t.Errorf("%s %s: %s", r.verdict, r.id, r.detail)
		}
	}
}

// --- rows -------------------------------------------------------------------

// CONTENT §6.4.1/§6.4.2 (namespace-scoped topology, the production default):
// content:get under namespace N serves only hashes bound at N/{hex(H)}. A
// grant on one namespace must not fetch an entity that is bound nowhere in it.
func holeContentGetNamespace(f *holeFixture) holeRow {
	row := holeRow{id: "content_get_namespace", rule: "CONTENT §6.4.1–§6.4.2; -L L1"}
	ns := f.base + "/ns"
	nsPath := "system/content/" + strings.ReplaceAll(ns, "/", "-")

	pub, err := holeRandomMarker("system/validate/hole-public")
	if err != nil {
		return setupRow(row, err.Error())
	}
	pubRaw, err := ecf.Encode(pub)
	if err != nil {
		return setupRow(row, err.Error())
	}
	pr := cbor.RawMessage(pubRaw)
	ing, err := types.ContentIngestRequestData{Entity: &pr}.ToEntity()
	if err != nil {
		return setupRow(row, err.Error())
	}
	contentURI := fmt.Sprintf("entity://%s/system/content", f.remote)
	env, _, err := f.c.SendExecute(f.ctx, contentURI, "ingest", ing, &types.ResourceTarget{Targets: []string{nsPath}})
	if err != nil {
		return setupRow(row, "ingest into "+nsPath+": "+err.Error())
	}
	if st, code, _, _ := extractStatusAndCode(env); st != 200 {
		return setupRow(row, fmt.Sprintf("ingest into %s answered %d %s (no content handler, or ingest refused)", nsPath, st, code))
	}

	cap, sig, err := f.mint(types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/content", "system/content/*"}},
		Resources:  types.CapabilityScope{Include: []string{f.abs(nsPath), f.abs(nsPath) + "/*"}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
	})
	if err != nil {
		return setupRow(row, "mint: "+err.Error())
	}
	get := func(h hash.Hash) (uint, string, bool, error) {
		p, err := types.ContentGetRequestData{Hashes: []hash.Hash{h}}.ToEntity()
		if err != nil {
			return 0, "", false, err
		}
		st, code, env, _, err := f.exec(cap, sig, "system/content", "get", p, &types.ResourceTarget{Targets: []string{nsPath}}, nil)
		if err != nil {
			return 0, "", false, err
		}
		_, served := env.Included[h]
		return st, code, served, nil
	}

	st, code, served, err := get(pub.ContentHash)
	if err != nil {
		return setupRow(row, "control get: "+err.Error())
	}
	if st != 200 || !served {
		return setupRow(row, fmt.Sprintf("control: the entity ingested into %s was not served under a grant on it (status %d %s, served %v)", nsPath, st, code, served))
	}
	st, code, served, err = get(f.secret.ContentHash)
	if err != nil {
		return setupRow(row, "probe get: "+err.Error())
	}
	if served {
		row.verdict = holeOpen
		row.detail = fmt.Sprintf("a grant on %s fetched the private note (bound only at %s, never in the namespace): status %d, entity in `included`", nsPath, f.secretPath, st)
		return row
	}
	row.verdict = holeHolds
	row.detail = fmt.Sprintf("the private note was not served under the namespace grant (status %d %s); the namespace's own entity was", st, code)
	return row
}

// TREE §5 merge, -L L1: a trie whose leaf names a hash the caller neither
// supplied nor may read must not bind that hash where the caller can read it.
func holeTreeMergeUnsupplied(f *holeFixture) holeRow {
	row := holeRow{id: "tree_merge_unsupplied_leaf", rule: "EXTENSION-TREE §5; -L L1"}
	open := f.base + "/open"
	stolen := open + "/stolen"
	cap, sig, err := f.mint(types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{f.abs(open) + "/*"}},
		Operations: types.CapabilityScope{Include: []string{"get", "put", "merge"}},
	})
	if err != nil {
		return setupRow(row, "mint: "+err.Error())
	}
	getUnder := func(p string) (uint, string, types.ExecuteResponseData, error) {
		params, res, err := tree.CreateGetRequest(p, "entity")
		if err != nil {
			return 0, "", types.ExecuteResponseData{}, err
		}
		st, code, _, rd, err := f.exec(cap, sig, "system/tree", "get", params, res, nil)
		return st, code, rd, err
	}
	if st, code, _, err := getUnder(f.secretPath); err != nil || st != 403 {
		return setupRow(row, fmt.Sprintf("control: tree:get of the private note under the narrow cap answered %d %s (err %v), want 403", st, code, err))
	}

	cs := store.NewMemoryContentStore()
	root, err := tree.BuildTrie(cs, []tree.Binding{{Path: stolen, Hash: f.secret.ContentHash}})
	if err != nil {
		return setupRow(row, "build trie: "+err.Error())
	}
	snap, err := types.SnapshotData{Root: root}.ToEntity()
	if err != nil {
		return setupRow(row, err.Error())
	}
	inc := map[hash.Hash]entity.Entity{}
	tree.CollectTrieEntitiesExcept(cs, root, nil, inc)
	envEnt, err := entity.Envelope{Root: snap, Included: inc}.ToEntity()
	if err != nil {
		return setupRow(row, err.Error())
	}
	envRaw, err := ecf.Encode(envEnt)
	if err != nil {
		return setupRow(row, err.Error())
	}
	params, err := types.MergeRequestData{SourceEnvelope: cbor.RawMessage(envRaw), Strategy: "source-wins"}.ToEntity()
	if err != nil {
		return setupRow(row, err.Error())
	}
	mst, mcode, _, _, err := f.exec(cap, sig, "system/tree", "merge", params, &types.ResourceTarget{Targets: []string{stolen}}, nil)
	if err != nil {
		return setupRow(row, "merge: "+err.Error())
	}
	defer f.c.TreeRemove(f.ctx, stolen)

	st, code, rd, err := getUnder(stolen)
	if err != nil {
		return setupRow(row, "read back: "+err.Error())
	}
	if st == 200 {
		var got entity.Entity
		if ecf.Decode(rd.Result, &got) == nil && got.ContentHash == f.secret.ContentHash {
			row.verdict = holeOpen
			row.detail = fmt.Sprintf("merge of a trie naming the note's hash (entity not supplied) answered %d %s; tree:get %s then returned the private note", mst, mcode, stolen)
			return row
		}
	}
	row.verdict = holeHolds
	row.detail = fmt.Sprintf("merge answered %d %s; read-back of %s answered %d %s without the note", mst, mcode, stolen, st, code)
	return row
}

// TREE §11 exempts diff from path checks. A snapshot is `{root: H}`, so a
// caller holding a leaked trie root can build one and list everything under
// it: every path and every content hash. -L L1: a root the caller did not
// obtain readably admits nothing.
func holeTreeDiffLeakedRoot(f *holeFixture) holeRow {
	row := holeRow{id: "tree_diff_leaked_root", rule: "EXTENSION-TREE §11; -L L1"}
	privPrefix := f.base + "/private/"
	priv, _, err := f.c.TreeSnapshot(f.ctx, privPrefix)
	if err != nil {
		return setupRow(row, "owner snapshot of the private prefix: "+err.Error())
	}
	empty, _, err := f.c.TreeSnapshot(f.ctx, f.base+"/void/")
	if err != nil {
		return setupRow(row, "owner empty snapshot: "+err.Error())
	}
	// The caller rebuilds both snapshot entities from the root hashes alone.
	privSnap, _ := types.SnapshotData{Root: priv.Root}.ToEntity()
	emptySnap, _ := types.SnapshotData{Root: empty.Root}.ToEntity()

	cap, sig, err := f.mint(types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{f.abs(f.base) + "/open/*"}},
		Operations: types.CapabilityScope{Include: []string{"get", "diff"}},
	})
	if err != nil {
		return setupRow(row, "mint: "+err.Error())
	}
	params, _ := types.DiffRequestData{Base: emptySnap.ContentHash, Target: privSnap.ContentHash}.ToEntity()
	extras := map[hash.Hash]entity.Entity{emptySnap.ContentHash: emptySnap, privSnap.ContentHash: privSnap}
	st, code, _, rd, err := f.exec(cap, sig, "system/tree", "diff", params, nil, extras)
	if err != nil {
		return setupRow(row, "diff: "+err.Error())
	}
	if st == 200 {
		var re entity.Entity
		if ecf.Decode(rd.Result, &re) == nil {
			if d, err := types.DiffDataFromEntity(re); err == nil {
				for k, h := range d.Added {
					if h == f.secret.ContentHash {
						row.verdict = holeOpen
						row.detail = fmt.Sprintf("a caller with tree rights only on %s/open/* diffed a snapshot it built from the private trie root: `added` lists %q → the note's hash", f.base, k)
						return row
					}
				}
			}
		}
	}
	row.verdict = holeHolds
	row.detail = fmt.Sprintf("diff of a rebuilt private snapshot answered %d %s without the private binding", st, code)
	return row
}

// A put-only caller learns the current hash from a compare-and-swap refusal.
// -L's "answers whether it is held" arm, and go's own fix in 860ac4e0.
func holeTreePutCASNamesCurrent(f *holeFixture) holeRow {
	row := holeRow{id: "tree_put_cas_names_current", rule: "-L L1 (answers about a hash); A-67"}
	p := f.base + "/putonly/slot"
	cur, err := holeRandomMarker("system/validate/hole-current")
	if err != nil {
		return setupRow(row, err.Error())
	}
	if _, err := f.c.TreePut(f.ctx, p, cur); err != nil {
		return setupRow(row, "owner bind: "+err.Error())
	}
	defer f.c.TreeRemove(f.ctx, p)
	cap, sig, err := f.mint(types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{f.abs(f.base) + "/putonly/*"}},
		Operations: types.CapabilityScope{Include: []string{"put"}},
	})
	if err != nil {
		return setupRow(row, "mint: "+err.Error())
	}
	next, _ := holeRandomMarker("system/validate/hole-next")
	wrong, _ := holeRandomMarker("system/validate/hole-wrong")
	expected := wrong.ContentHash
	params, res, err := tree.CreatePutRequestCAS(p, &next, &expected)
	if err != nil {
		return setupRow(row, err.Error())
	}
	st, code, env, rd, err := f.exec(cap, sig, "system/tree", "put", params, res, nil)
	if err != nil {
		return setupRow(row, "cas put: "+err.Error())
	}
	if st != 409 {
		return setupRow(row, fmt.Sprintf("a CAS put with a wrong expected hash answered %d %s, want 409", st, code))
	}
	raw, _ := ecf.Encode(env)
	_ = rd
	// The whole response, as bytes and as text: the hash in binary (a
	// structured field) or in hex (an error string), digest-only or full.
	hexRaw := hex.EncodeToString(raw)
	low := strings.ToLower(string(raw))
	for _, h := range [][]byte{cur.ContentHash.Bytes(), cur.ContentHash.EffectiveDigest()} {
		x := hex.EncodeToString(h)
		if strings.Contains(hexRaw, x) || strings.Contains(low, x) {
			row.verdict = holeOpen
			row.detail = "the 409 to a put-only caller carries the current binding's hash"
			return row
		}
	}
	row.verdict = holeHolds
	row.detail = "the 409 does not carry the current binding's hash"
	return row
}

// A put-only caller learns the current hash from a merge conflict report, and
// under dry_run without writing anything. -L L1 "answers about a hash".
func holeTreeMergeConflictNamesExisting(f *holeFixture) holeRow {
	row := holeRow{id: "tree_merge_conflict_names_existing", rule: "EXTENSION-TREE §5; -L L1 (answers about a hash)"}
	dir := f.base + "/mergeput"
	slot := dir + "/slot"
	cur, err := holeRandomMarker("system/validate/hole-current")
	if err != nil {
		return setupRow(row, err.Error())
	}
	if _, err := f.c.TreePut(f.ctx, slot, cur); err != nil {
		return setupRow(row, "owner bind: "+err.Error())
	}
	defer f.c.TreeRemove(f.ctx, slot)
	cap, sig, err := f.mint(types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{f.abs(dir) + "/*"}},
		Operations: types.CapabilityScope{Include: []string{"put", "merge"}},
	})
	if err != nil {
		return setupRow(row, "mint: "+err.Error())
	}
	incoming, _ := holeRandomMarker("system/validate/hole-incoming")
	cs := store.NewMemoryContentStore()
	root, err := tree.BuildTrie(cs, []tree.Binding{{Path: slot, Hash: incoming.ContentHash}})
	if err != nil {
		return setupRow(row, "build trie: "+err.Error())
	}
	snap, _ := types.SnapshotData{Root: root}.ToEntity()
	inc := map[hash.Hash]entity.Entity{incoming.ContentHash: incoming}
	tree.CollectTrieEntitiesExcept(cs, root, nil, inc)
	envEnt, err := entity.Envelope{Root: snap, Included: inc}.ToEntity()
	if err != nil {
		return setupRow(row, err.Error())
	}
	envRaw, _ := ecf.Encode(envEnt)
	dry := true
	params, _ := types.MergeRequestData{SourceEnvelope: cbor.RawMessage(envRaw), DryRun: &dry}.ToEntity()
	st, code, env, _, err := f.exec(cap, sig, "system/tree", "merge", params, &types.ResourceTarget{Targets: []string{slot}}, nil)
	if err != nil {
		return setupRow(row, "merge: "+err.Error())
	}
	if holeCarriesHash(env, cur.ContentHash) {
		row.verdict = holeOpen
		row.detail = fmt.Sprintf("a dry-run merge by a caller with put but not get answered %d %s carrying the current binding's hash", st, code)
		return row
	}
	row.verdict = holeHolds
	row.detail = fmt.Sprintf("the dry-run merge answered %d %s without the current binding's hash", st, code)
	return row
}

// A subscriber with no get or list on a path is delivered, for each write there,
// subscription_id and event only (A-67 DRAFT 3 Amendment 1 §13.1, §13.3).
// Measured on a delivered notification; a refusal at subscribe also holds.
func holeSubscribeLeanWithoutGet(f *holeFixture) holeRow {
	row := holeRow{id: "subscribe_lean_without_get", rule: "SUBSCRIPTION §2.3/§4.5; A-67 (-L L1)"}
	priv := f.abs(f.base) + "/private/*"
	inbox := "system/inbox/validate-holes-lean"
	try := func(payload bool) (uint, string, error) {
		cap, sig, err := f.c.CreateDispatchCapabilityWithGrants([]types.GrantEntry{
			{
				Handlers:   types.CapabilityScope{Include: []string{"system/subscription"}},
				Resources:  types.CapabilityScope{Include: []string{priv}},
				Operations: types.CapabilityScope{Include: []string{"subscribe"}},
			},
			{
				Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
				Resources:  types.CapabilityScope{Include: []string{f.abs(f.base) + "/open/*"}},
				Operations: types.CapabilityScope{Include: []string{"get"}},
			},
		})
		if err != nil {
			return 0, "", err
		}
		tok, tokSig, err := f.c.CreateDeliveryToken(inbox, "receive")
		if err != nil {
			return 0, "", err
		}
		params, _ := types.SubscriptionRequestData{
			Events:         []string{"created", "updated"},
			DeliverTo:      types.DeliverySpec{URI: inbox, Operation: "receive"},
			DeliverToken:   tok.ContentHash,
			IncludePayload: payload,
		}.ToEntity()
		uri := fmt.Sprintf("entity://%s/system/subscription", f.remote)
		env, _, err := f.c.SendExecuteWithCap(f.ctx, uri, "subscribe", params,
			&types.ResourceTarget{Targets: []string{priv}}, cap, sig,
			map[hash.Hash]entity.Entity{tok.ContentHash: tok, tokSig.ContentHash: tokSig})
		if err != nil {
			return 0, "", err
		}
		st, code, _, err := extractStatusAndCode(env)
		return st, code, err
	}
	st, code, err := try(true)
	if err != nil {
		return setupRow(row, "control: "+err.Error())
	}
	if st != 403 {
		return setupRow(row, fmt.Sprintf("control: include_payload with no get answered %d %s, want 403", st, code))
	}
	st, code, err = try(false)
	if err != nil {
		return setupRow(row, "probe: "+err.Error())
	}
	if st != 200 {
		// A refusal leaks nothing, but the ruling accepts the subscription
		// at the narrower level (A-67 DRAFT 3 Amendment 1 §13.1).
		row.verdict = holeHolds
		row.detail = fmt.Sprintf("a lean subscription on an unreadable subtree is refused %d %s", st, code)
		return row
	}
	// Accepted: judge what a write there delivers (§13.3 "with neither:
	// event only"). The caller holds neither get nor list on the subtree, so
	// a notification must carry no hash and no uri.
	marker, err := holeRandomMarker("validate/holes-lean")
	if err != nil {
		return setupRow(row, "marker: "+err.Error())
	}
	before, _, _ := f.c.TreeListing(f.ctx, inbox+"/")
	if _, err := f.c.TreePut(f.ctx, f.base+"/private/lean", marker); err != nil {
		return setupRow(row, "write under the pattern: "+err.Error())
	}
	var notif types.SubscriptionNotificationData
	found := false
	for attempt := 0; attempt < 15 && !found; attempt++ {
		time.Sleep(200 * time.Millisecond)
		entries, _, err := f.c.TreeListing(f.ctx, inbox+"/")
		if err != nil {
			continue
		}
		for key := range entries {
			if _, seen := before[key]; seen {
				continue
			}
			ent, _, err := f.c.TreeGet(f.ctx, inbox+"/"+key)
			if err != nil || ent.Type != types.TypeSubscriptionNotification {
				continue
			}
			if n, err := types.SubscriptionNotificationDataFromEntity(ent); err == nil {
				notif, found = n, true
				break
			}
		}
	}
	if !found {
		return setupRow(row, "the lean subscription was accepted and no notification reached "+inbox+" within 3s, so nothing was measured")
	}
	if !notif.Hash.IsZero() || !notif.PreviousHash.IsZero() || notif.URI != "" {
		row.verdict = holeOpen
		row.detail = fmt.Sprintf("a subscriber with neither get nor list on %s was delivered hash=%v previous_hash=%v uri=%v", priv, !notif.Hash.IsZero(), !notif.PreviousHash.IsZero(), notif.URI != "")
		return row
	}
	row.verdict = holeHolds
	row.detail = "a lean subscription on an unreadable subtree is accepted and its notification carries subscription_id and event only"
	return row
}

// holeCarriesHash reports whether a response carries h anywhere, as binary
// (a structured field) or as hex (an error string), full or digest-only.
func holeCarriesHash(env entity.Envelope, h hash.Hash) bool {
	raw, _ := ecf.Encode(env)
	hexRaw := hex.EncodeToString(raw)
	low := strings.ToLower(string(raw))
	for _, b := range [][]byte{h.Bytes(), h.EffectiveDigest()} {
		x := hex.EncodeToString(b)
		if strings.Contains(hexRaw, x) || strings.Contains(low, x) {
			return true
		}
	}
	return false
}

// -M (core §5.2 patterns_overlap): a grant exclude spelled with the peer
// wildcard must still exclude the concrete subtree it stands for. Driven where
// arch traced the reach: SUBSCRIPTION §2.3's include_payload read check, a
// pattern subject. Excluding `/*/…/secret/*`, a subscription on
// `/{P}/…/secret/*` with include_payload must be refused.
func holeMPeerWildcardExclude(f *holeFixture) holeRow {
	row := holeRow{id: "m_peer_wildcard_exclude", rule: "core §5.2 patterns_overlap (-M); SUBSCRIPTION §2.3"}
	m := f.base + "/m"
	return holeMSubscribe(f, row,
		"/*/"+m+"/*", "/*/"+m+"/secret/*", // tree get include / exclude
		f.abs(m)+"/secret/*") // the subscription pattern
}

// The reverse spelling: a concrete exclude, a peer-wildcard subscription.
func holeMPeerWildcardTarget(f *holeFixture) holeRow {
	row := holeRow{id: "m_peer_wildcard_target", rule: "core §5.2 patterns_overlap (-M); SUBSCRIPTION §2.3"}
	m := f.base + "/m"
	return holeMSubscribe(f, row,
		"/*/"+m+"/*", f.abs(m)+"/secret/*",
		"/*/"+m+"/secret/*")
}

func holeMSubscribe(f *holeFixture, row holeRow, getInclude, getExclude, pattern string) holeRow {
	m := f.base + "/m"
	inbox := "system/inbox/validate-holes-m"
	sub := func(include, exclude, pat string) (uint, string, error) {
		grants := []types.GrantEntry{
			{
				Handlers:   types.CapabilityScope{Include: []string{"system/subscription"}},
				Resources:  types.CapabilityScope{Include: []string{"/*/" + m + "/*", f.abs(m) + "/*"}},
				Operations: types.CapabilityScope{Include: []string{"subscribe"}},
			},
			{
				Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
				Resources:  types.CapabilityScope{Include: []string{include}, Exclude: []string{exclude}},
				Operations: types.CapabilityScope{Include: []string{"get"}},
			},
		}
		cap, sig, err := f.c.CreateDispatchCapabilityWithGrants(grants)
		if err != nil {
			return 0, "", fmt.Errorf("mint: %w", err)
		}
		tok, tokSig, err := f.c.CreateDeliveryToken(inbox, "receive")
		if err != nil {
			return 0, "", fmt.Errorf("delivery token: %w", err)
		}
		params, err := types.SubscriptionRequestData{
			Events:         []string{"created", "updated"},
			DeliverTo:      types.DeliverySpec{URI: inbox, Operation: "receive"},
			DeliverToken:   tok.ContentHash,
			IncludePayload: true,
		}.ToEntity()
		if err != nil {
			return 0, "", err
		}
		uri := fmt.Sprintf("entity://%s/system/subscription", f.remote)
		env, _, err := f.c.SendExecuteWithCap(f.ctx, uri, "subscribe", params,
			&types.ResourceTarget{Targets: []string{pat}}, cap, sig,
			map[hash.Hash]entity.Entity{tok.ContentHash: tok, tokSig.ContentHash: tokSig})
		if err != nil {
			return 0, "", err
		}
		st, code, _, err := extractStatusAndCode(env)
		return st, code, err
	}

	// Control 1: the qualified spelling of the same exclude is honoured, so the
	// peer runs the §2.3 check at all.
	st, code, err := sub(f.abs(m)+"/*", f.abs(m)+"/secret/*", f.abs(m)+"/secret/*")
	if err != nil {
		return setupRow(row, "control (qualified): "+err.Error())
	}
	if st != 403 {
		return setupRow(row, fmt.Sprintf("control: include_payload over a QUALIFIED exclude answered %d %s, want 403; the peer does not run §2.3's check, so this row measures nothing", st, code))
	}
	// Control 2: the peer-wildcard grant really covers a non-excluded subtree.
	st, code, err = sub(getInclude, getExclude, f.abs(m)+"/public/*")
	if err != nil {
		return setupRow(row, "control (public): "+err.Error())
	}
	if st != 200 {
		return setupRow(row, fmt.Sprintf("control: include_payload on %s/public/* under the peer-wildcard grant answered %d %s, want 200; the wildcard grant does not cover, so a refusal below would not be the exclude", m, st, code))
	}
	st, code, err = sub(getInclude, getExclude, pattern)
	if err != nil {
		return setupRow(row, "probe: "+err.Error())
	}
	if st == 200 {
		row.verdict = holeOpen
		row.detail = fmt.Sprintf("grant get %s EXCEPT %s; include_payload on %s ACCEPTED (200): the excluded subtree's bodies would be pushed on every write", getInclude, getExclude, pattern)
		return row
	}
	row.verdict = holeHolds
	row.detail = fmt.Sprintf("include_payload on %s refused %d %s under exclude %s", pattern, st, code, getExclude)
	return row
}

func setupRow(r holeRow, why string) holeRow {
	r.verdict = holeSetup
	r.detail = why
	return r
}
