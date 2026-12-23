package revision

import (
	"context"
	"encoding/hex"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// rulePeer is one peer of an in-process two-peer merge: the same version DAG
// built in its own store (versions are content-addressed, so both peers hold
// the same hashes), and its own peer-local merge config.
type rulePeer struct {
	h    *Handler
	hctx *handler.HandlerContext
}

func newRulePeer() *rulePeer { return &rulePeer{h: NewHandler(), hctx: newTestContext()} }

func (p *rulePeer) put(t *testing.T, typ string, data any) hash.Hash {
	t.Helper()
	raw, err := ecf.Encode(data)
	if err != nil {
		t.Fatal(err)
	}
	e, err := entity.NewEntity(typ, cbor.RawMessage(raw))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.hctx.Store.Put(e); err != nil {
		t.Fatal(err)
	}
	return e.ContentHash
}

func (p *rulePeer) version(t *testing.T, bindings map[string]hash.Hash, parents ...hash.Hash) hash.Hash {
	t.Helper()
	var bs []tree.Binding
	for k, v := range bindings {
		bs = append(bs, tree.Binding{Path: k, Hash: v})
	}
	root, err := tree.BuildTrie(p.hctx.Store, bs)
	if err != nil {
		t.Fatal(err)
	}
	return putVersion(t, p.hctx, root, parents...).ContentHash
}

// config sets a peer-local per-path merge config (§5.1 step 2).
func (p *rulePeer) config(t *testing.T, name, pattern, strategy string) {
	t.Helper()
	storeEntity(t, p.hctx, mergeConfigPathScope(name), types.TypeRevisionMergeConfig,
		types.RevisionMergeConfigData{Pattern: pattern, Strategy: strategy})
}

// merge sets head to mine, keeps theirs on a branch, and merges theirs.
func (p *rulePeer) merge(t *testing.T, mine, theirs hash.Hash, params types.RevisionMergeParamsData) (*handler.Response, types.RevisionMergeResultData) {
	t.Helper()
	if err := p.hctx.LocationIndex.Set(headPath(testPH(p.hctx, "data/")), mine); err != nil {
		t.Fatal(err)
	}
	keepOnBranch(t, p.hctx, "data/", "theirs", theirs)
	params.Prefix, params.RemoteVersion = "data/", theirs
	resp, err := p.h.Handle(context.Background(), makeRequest(t, p.hctx, "merge", params))
	if err != nil {
		t.Fatal(err)
	}
	res, _ := types.RevisionMergeResultDataFromEntity(resp.Result)
	return resp, res
}

func (p *rulePeer) bindings(t *testing.T, v hash.Hash) map[string]hash.Hash {
	t.Helper()
	ver, ok := loadVersion(p.hctx, v)
	if !ok {
		t.Fatalf("version %s not held", v)
	}
	return mustCollectBindings(p.hctx.Store, ver.Root, "")
}

type ruleSpec struct {
	Pattern            string `cbor:"pattern,omitempty"`
	Strategy           string `cbor:"strategy,omitempty"`
	DeletionResolution string `cbor:"deletion_resolution,omitempty"`
	Handler            string `cbor:"handler,omitempty"`
}

func ruleRecordData(rules any, extra map[string]any) map[string]any {
	d := map[string]any{"rules": rules}
	for k, v := range extra {
		d[k] = v
	}
	return d
}

// stateWorld builds, at one peer, base → {mine, theirs} for EXTENSION-
// REVISION 4.0's rule rows (§2.3a, §5.1): `doc` deleted at mine (the
// canonical marker) and edited at theirs, which the default
// preserve-on-conflict decides as the edit and a rule's deletion-wins as the
// marker; and `other`, one field changed two ways, open under the default.
// Base and both sides bind at ruleAt whatever rule returns (nothing when it
// returns zero), so the state there is that rule.
func stateWorld(t *testing.T, p *rulePeer, ruleAt string, rule func(*rulePeer) hash.Hash) (mine, theirs, edit hash.Hash) {
	t.Helper()
	doc := func(v string) hash.Hash { return p.put(t, "test/doc", map[string]string{"x": v}) }
	marker, _ := entity.NewEntity(types.TypeDeletionMarker, cbor.RawMessage{0xa0})
	if _, err := p.hctx.Store.Put(marker); err != nil {
		t.Fatal(err)
	}
	bb := map[string]hash.Hash{"doc": doc("base"), "other": doc("obase")}
	if rule != nil {
		if r := rule(p); !r.IsZero() {
			bb[ruleAt] = r
		}
	}
	base := p.version(t, bb)
	side := func(m map[string]hash.Hash) map[string]hash.Hash {
		if r, ok := bb[ruleAt]; ok {
			m[ruleAt] = r
		}
		return m
	}
	edit = doc("theirs")
	mine = p.version(t, side(map[string]hash.Hash{"doc": types.CanonicalDeletionMarkerHash(), "other": doc("omine")}), base)
	theirs = p.version(t, side(map[string]hash.Hash{"doc": edit, "other": doc("otheirs")}), base)
	return
}

// stateTwoPeers goes in over one pair of stateWorld heads at two peers whose
// peer-local configs would decide `doc` two ways (A: deletion-wins, B:
// deterministic) and leave `other` open in their own resolution (a going-in
// has no side, §5.1), each merging the other's head. It returns both
// versions, A, and the edit.
func stateTwoPeers(t *testing.T, ruleAt string, rule func(*rulePeer) hash.Hash) (a, b hash.Hash, pa *rulePeer, edit hash.Hash) {
	t.Helper()
	pa, pb := newRulePeer(), newRulePeer()
	storeEntity(t, pa.hctx, mergeConfigPathScope("all"), types.TypeRevisionMergeConfig,
		types.RevisionMergeConfigData{Pattern: "*", Strategy: "source-wins", DeletionResolution: "deletion-wins"})
	storeEntity(t, pb.hctx, mergeConfigPathScope("all"), types.TypeRevisionMergeConfig,
		types.RevisionMergeConfigData{Pattern: "*", Strategy: "target-wins", DeletionResolution: "deterministic"})
	mineA, theirsA, edit := stateWorld(t, pa, ruleAt, rule)
	mineB, theirsB, _ := stateWorld(t, pb, ruleAt, rule)
	if mineA != mineB || theirsA != theirsB {
		t.Fatal("rig: the two peers built different DAGs")
	}
	respA, ra := pa.merge(t, mineA, theirsA, types.RevisionMergeParamsData{})
	respB, rb := pb.merge(t, theirsB, mineB, types.RevisionMergeParamsData{})
	if respA.Status != 200 || respB.Status != 200 {
		t.Fatalf("merges: %d %s, %d %s", respA.Status, errCode(t, respA), respB.Status, errCode(t, respB))
	}
	return ra.Version, rb.Version, pa, edit
}

func docRule(t *testing.T, typ string, rules []ruleSpec) func(*rulePeer) hash.Hash {
	return func(p *rulePeer) hash.Hash { return p.put(t, typ, ruleRecordData(rules, nil)) }
}

var docDeletionWins = []ruleSpec{{Pattern: "doc", Strategy: "three-way", DeletionResolution: "deletion-wins"}}

// wantDefault asserts the default rule decided v: `doc` the edit, `other`
// open, at peer p.
func wantDefault(t *testing.T, what string, p *rulePeer, v, edit hash.Hash) {
	t.Helper()
	got := p.bindings(t, v)
	if got["doc"] != edit || !got[conflictsDir+"doc"].IsZero() || got[conflictsDir+"other"].IsZero() {
		t.Fatalf("%s: doc %s (record %v), other's record %v; want the default: the edit %s, no record at doc, other open",
			what, got["doc"], !got[conflictsDir+"doc"].IsZero(), !got[conflictsDir+"other"].IsZero(), edit)
	}
}

// REV-RULE-IN-THE-STATE (EXTENSION-REVISION 4.0 §2.3a, §5.1; restated from
// the retired REV-RULE-FROM-BASE): two peers with different peer-local
// configs go in over one pair of heads whose state binds a .merge-rule
// deciding `doc`: one derived version, `doc` the marker. Arm 2: `other`, no
// entry matching, open under the default at both. Arm 3: another type at
// .merge-rule, and a record at notes/.merge-rule: neither is a rule, the
// default decides. Control: no rule record, the default at both, and one
// version still (peer-local config never enters a sync merge).
func TestRuleRecord_InTheStateDecidesAtBothPeers(t *testing.T) {
	a, b, pa, _ := stateTwoPeers(t, mergeRulePath, docRule(t, types.TypeRevisionMergeRule, docDeletionWins))
	if a != b {
		t.Fatalf("with a rule record in the state the peers made %s and %s; want one version", a, b)
	}
	got := pa.bindings(t, a)
	if got["doc"] != types.CanonicalDeletionMarkerHash() || !got[conflictsDir+"doc"].IsZero() {
		t.Fatalf("doc = %s; the state's deletion-wins binds the marker, no record", got["doc"])
	}
	if got[conflictsDir+"other"].IsZero() {
		t.Fatal("arm 2: other, which no entry matches, is not open under the default")
	}
	ctrlA, ctrlB, pc, edit := stateTwoPeers(t, mergeRulePath, nil)
	if ctrlA != ctrlB {
		t.Fatalf("control: with no rule record the peers made %s and %s; peer-local config entered the sync merge", ctrlA, ctrlB)
	}
	wantDefault(t, "control", pc, ctrlA, edit)
	for what, at := range map[string]string{"another type at .merge-rule": mergeRulePath, "a record at notes/.merge-rule": "notes/.merge-rule"} {
		typ := types.TypeRevisionMergeRule
		if at == mergeRulePath {
			typ = "test/doc"
		}
		a, b, p, edit := stateTwoPeers(t, at, docRule(t, typ, docDeletionWins))
		if a != b {
			t.Fatalf("arm 3, %s: %s and %s; want one version", what, a, b)
		}
		wantDefault(t, "arm 3, "+what, p, a, edit)
	}
}

// §2.3a: a record whose `rules` is malformed is still a record, every path
// taking the default. An entry with no strategy, an unknown strategy, or an
// invalid pattern is skipped, and so is one whose deletion_resolution is not
// one of §2.3's four.
func TestRuleRecord_MalformedRulesAreStillARecord(t *testing.T) {
	for name, data := range map[string]any{
		"rules not an array": map[string]any{"rules": "three-way"},
		"data not a map":     "a string",
		"entries skipped": ruleRecordData([]any{
			ruleSpec{Pattern: "doc", DeletionResolution: "deletion-wins"},
			ruleSpec{Pattern: "doc", Strategy: "bogus", DeletionResolution: "deletion-wins"},
			ruleSpec{Pattern: "d*c*", Strategy: "three-way", DeletionResolution: "deletion-wins"},
			ruleSpec{Pattern: "doc", Strategy: "three-way", DeletionResolution: "system/x"},
			"not a map",
		}, nil),
	} {
		data := data
		t.Run(name, func(t *testing.T) {
			a, b, p, edit := stateTwoPeers(t, mergeRulePath, func(p *rulePeer) hash.Hash { return p.put(t, types.TypeRevisionMergeRule, data) })
			if a != b {
				t.Fatalf("%s: the peers made %s and %s; a malformed record is still a record", name, a, b)
			}
			wantDefault(t, name, p, a, edit)
		})
	}
}

// REV-RULE-MARKER-1 (4.0, restated): a state binding a deletion marker at
// .merge-rule: no rule record, the default rule, no 409.
func TestRuleRecord_ADeletionMarkerIsNoRecord(t *testing.T) {
	a, b, p, edit := stateTwoPeers(t, mergeRulePath, func(*rulePeer) hash.Hash { return types.CanonicalDeletionMarkerHash() })
	if a != b {
		t.Fatalf("the peers made %s and %s; want one version", a, b)
	}
	wantDefault(t, "a marker at .merge-rule", p, a, edit)
}

// REV-MISSING-READ-IS-NO-ANSWER, at the operation (4.0 §3.7; restated from
// §11.2's 409 naming the merge base, which 4.0 retires with the base): the
// state binds .merge-rule and its entity is not held → 502 incomplete_walk
// naming it, never the default rule. The walk's own half is
// TestPerFile_RevMissingReadIsNoAnswer.
func TestRuleRecord_NotHeldIsAnIncompleteWalk(t *testing.T) {
	p := newRulePeer()
	absent, _ := entity.NewEntity(types.TypeRevisionMergeRule, cbor.RawMessage{0xa0})
	mine, theirs, _ := stateWorld(t, p, mergeRulePath, func(*rulePeer) hash.Hash { return absent.ContentHash })
	resp, _ := p.merge(t, mine, theirs, types.RevisionMergeParamsData{})
	ed, err := types.ErrorDataFromEntity(resp.Result)
	if resp.Status != 502 || err != nil || ed.Code != "incomplete_walk" || ed.MissingHash != absent.ContentHash {
		t.Fatalf("merge: %d %s missing %s; want 502 incomplete_walk naming the rule %s", resp.Status, ed.Code, ed.MissingHash, absent.ContentHash)
	}
}

// REV-RULE-NAMES-NO-HANDLER ⛔ (4.0, restated): entries naming a handler (the
// sentinel with a path, a handler member on a built-in strategy, a
// deletion_resolution that is a path) are skipped. The handler the peer has
// installed and configured receives no merge-request, and the merge decides
// as the record without them: each entry, read, would keep the edit at
// `doc`; the tail binds the marker.
func TestRuleRecord_NamesNoHandler(t *testing.T) {
	called := 0
	build := func(rules []ruleSpec) map[string]hash.Hash {
		p := newRulePeer()
		p.hctx.Execute = func(_ context.Context, _ string, _ string, _ entity.Entity, _ ...handler.ExecuteOption) (*handler.Response, error) {
			called++
			e, _ := types.RevisionMergeResponseData{Resolved: false}.ToEntity()
			return &handler.Response{Status: 200, Result: e}, nil
		}
		storeEntity(t, p.hctx, mergeConfigPathScope("h"), types.TypeRevisionMergeConfig,
			types.RevisionMergeConfigData{Pattern: "zzz", Strategy: "handler", Handler: "system/merge-driver"})
		mine, theirs, _ := stateWorld(t, p, mergeRulePath, docRule(t, types.TypeRevisionMergeRule, rules))
		resp, res := p.merge(t, mine, theirs, types.RevisionMergeParamsData{})
		if resp.Status != 200 {
			t.Fatalf("merge: %d %s", resp.Status, errCode(t, resp))
		}
		return p.bindings(t, res.Version)
	}
	tail := ruleSpec{Pattern: "*", Strategy: "three-way", DeletionResolution: "deletion-wins"}
	got := build([]ruleSpec{
		{Pattern: "doc", Strategy: "handler", Handler: "system/merge-driver"},
		{Pattern: "doc", Strategy: "three-way", Handler: "system/merge-driver"},
		{Pattern: "doc", Strategy: "three-way", DeletionResolution: "system/merge-driver"},
		tail,
	})
	if called != 0 {
		t.Fatalf("the installed handler received %d merge-request(s) from a rule record", called)
	}
	want := build([]ruleSpec{tail})
	if got["doc"] != types.CanonicalDeletionMarkerHash() || want["doc"] != got["doc"] {
		t.Fatalf("doc: with the handler entries %s; without them %s; want the tail's marker at both", got["doc"], want["doc"])
	}
	// The records differ, so do the versions and the records naming them:
	// what the merge decided is which paths it bound and left open.
	for k := range want {
		if _, ok := got[k]; !ok && k != mergeRulePath {
			t.Fatalf("%s bound without the handler entries, not with them", k)
		}
	}
	if len(got) != len(want) {
		t.Fatalf("with the handler entries the merge bound %d paths; without them %d", len(got), len(want))
	}
}

// REV-RULE-CHANGES-AT-BASE retired in 4.0 (the rule is read from the state;
// a rule change is REV-AGREED-PATH-STANDS: TestPerFile_RevAgreedPathStands).

// --- H-8 keep-both ---

// keepWorld: base → {mine, theirs} at `notes.txt`, records {content, mtime}.
func keepWorld(t *testing.T, p *rulePeer, base, mineRec, theirsRec map[string]any, extraMine, extraTheirs map[string]hash.Hash, rule hash.Hash) (mine, theirs, mEnt, tEnt hash.Hash) {
	t.Helper()
	bb := map[string]hash.Hash{"notes.txt": p.put(t, "test/file", base)}
	if !rule.IsZero() {
		bb[mergeRulePath] = rule
	}
	b := p.version(t, bb)
	mEnt, tEnt = p.put(t, "test/file", mineRec), p.put(t, "test/file", theirsRec)
	mb := map[string]hash.Hash{"notes.txt": mEnt}
	tb := map[string]hash.Hash{"notes.txt": tEnt}
	for k, v := range bb {
		if k != "notes.txt" {
			mb[k], tb[k] = v, v
		}
	}
	for k, v := range extraMine {
		mb[k] = v
	}
	for k, v := range extraTheirs {
		tb[k] = v
	}
	return p.version(t, mb, b), p.version(t, tb, b), mEnt, tEnt
}

// keepRule is a rule record deciding every path by keep-both, with the
// record-level fields given.
func keepRule(t *testing.T, extra map[string]any) func(*rulePeer) hash.Hash {
	return func(p *rulePeer) hash.Hash {
		return p.put(t, types.TypeRevisionMergeRule, ruleRecordData([]ruleSpec{{Pattern: "*", Strategy: "keep-both"}}, extra))
	}
}

// REV-KEEP-BOTH-THREE-WAY-FIRST (4.0, restated: the fields from the rule
// record, not per call): equal content, different fields changed → one
// merged record, no kept copy, no conflict record. And §5.1's keep-both row:
// a conflict only on a field keep_both_fields does not name → one entity,
// that field from the edit the display shows (§2.2: the smallest content
// hash), every other field as the field merge decided.
func TestKeepBoth_FieldMergeFirst(t *testing.T) {
	fields := map[string]any{"keep_both_fields": []string{"content"}}
	p := newRulePeer()
	mine, theirs, _, _ := keepWorld(t, p,
		map[string]any{"content": "a", "type": "text", "tag": "x"},
		map[string]any{"content": "a", "type": "text/plain", "tag": "x"},
		map[string]any{"content": "a", "type": "text", "tag": "y"}, nil, nil, keepRule(t, fields)(p))
	resp, res := p.merge(t, mine, theirs, types.RevisionMergeParamsData{})
	if resp.Status != 200 {
		t.Fatalf("merge: %d %s", resp.Status, errCode(t, resp))
	}
	got := p.bindings(t, res.Version)
	delete(got, mergeRulePath)
	if len(got) != 1 {
		t.Fatalf("bindings %v; want one merged record, no kept copy and no record", got)
	}
	ent, _ := p.hctx.Store.Get(got["notes.txt"])
	m, _ := fieldMap(ent.Data)
	if textOf(m["type"]) != "text/plain" || textOf(m["tag"]) != "y" {
		t.Fatalf("merged %v; want type from mine and tag from theirs", ent.Data)
	}

	// Both changed `type`, which keep_both_fields does not name.
	q := newRulePeer()
	mine, theirs, mEnt, tEnt := keepWorld(t, q,
		map[string]any{"content": "a", "type": "text", "tag": "x"},
		map[string]any{"content": "a", "type": "text/plain", "tag": "x"},
		map[string]any{"content": "a", "type": "text/markdown", "tag": "y"}, nil, nil, keepRule(t, fields)(q))
	_, res = q.merge(t, mine, theirs, types.RevisionMergeParamsData{})
	got = q.bindings(t, res.Version)
	delete(got, mergeRulePath)
	if len(got) != 1 {
		t.Fatalf("bindings %v; a conflict only outside keep_both_fields keeps nothing beside", got)
	}
	ent, _ = q.hctx.Store.Get(got["notes.txt"])
	m, _ = fieldMap(ent.Data)
	shownType := "text/markdown"
	if hashLess(mEnt, tEnt) {
		shownType = "text/plain"
	}
	if textOf(m["type"]) != shownType || textOf(m["tag"]) != "y" {
		t.Fatalf("merged type %q tag %q; want type %q from the edit with the smaller content hash, tag y", textOf(m["type"]), textOf(m["tag"]), shownType)
	}
}

// REV-KEEP-BOTH-NAME (H-8 item 4, §3q.1).
func TestKeepBoth_Name(t *testing.T) {
	var h hash.Hash
	h.Algorithm = hash.AlgorithmSHA256
	copy(h.Digest[:], []byte{0x3f, 0xa9, 0xc0, 0xd2, 0x11})
	for in, want := range map[string]string{
		"notes.txt":      "notes.keep-both-3fa9c0d2.txt",
		"d/notes.txt":    "d/notes.keep-both-3fa9c0d2.txt",
		".profile":       ".profile.keep-both-3fa9c0d2",
		"Makefile":       "Makefile.keep-both-3fa9c0d2",
		"a.b/c":          "a.b/c.keep-both-3fa9c0d2",
		"arch.tar.gz":    "arch.tar.keep-both-3fa9c0d2.gz",
		"d/.hidden.conf": "d/.hidden.keep-both-3fa9c0d2.conf",
	} {
		if got := keepBothName(in, h); got != want {
			t.Errorf("keepBothName(%q) = %q; want %q", in, got, want)
		}
	}
}

// REV-KEEP-BOTH-ORDER, REV-KEEP-BOTH-ORDER-BESIDE (4.0, restated: the order
// from the state's rule record; a per-call order never reaches a sync merge,
// §5.1): two records colliding on `content`, the later declared modified_at
// on the side the content order ranks second. With the order the later one
// is shown at the path; without it, the smaller content hash (§2.2). Beside: each
// side's head declares its own entry under `.d/{entry_hex}/`; two
// declarations under one entry, the smallest key decides; `../x/` is read as
// absent.
func TestKeepBoth_OrderAndBeside(t *testing.T) {
	type world struct {
		p                        *rulePeer
		mine, theirs, mEnt, tEnt hash.Hash
		later                    hash.Hash // the entity whose declared time is later
	}
	declKey := func(p *rulePeer, ent hash.Hash, name string) string {
		eh, _ := floorHex(p.hctx.Store, ent)
		return ".d/" + eh + "/" + name
	}
	build := func(t *testing.T, beside bool, rule hash.Hash, ruleFn func(*rulePeer) hash.Hash) world {
		p := newRulePeer()
		if ruleFn != nil {
			rule = ruleFn(p)
		}
		var w world
		w.p = p
		// Find a shape where the later time is on the side the content order
		// ranks second (FOLLOWING Am. 11 §22.3: `low` keeps the path when no
		// order decides).
		for i := 0; i < 50; i++ {
			mineRec := map[string]any{"content": "mine", "n": i}
			theirsRec := map[string]any{"content": "theirs", "n": i}
			if !beside {
				mineRec["modified_at"], theirsRec["modified_at"] = uint64(100), uint64(200)
			}
			var em, et map[string]hash.Hash
			if beside {
				mE := p.put(t, "test/file", mineRec)
				tE := p.put(t, "test/file", theirsRec)
				em = map[string]hash.Hash{
					declKey(p, mE, "b"): p.put(t, "test/decl", map[string]any{"modified_at": uint64(100)}),
				}
				et = map[string]hash.Hash{
					declKey(p, tE, "a"): p.put(t, "test/decl", map[string]any{"modified_at": uint64(200)}),
					declKey(p, tE, "z"): p.put(t, "test/decl", map[string]any{"modified_at": uint64(1)}),
				}
			}
			mine, theirs, mEnt, tEnt := keepWorld(t, p, map[string]any{"content": "base", "n": i}, mineRec, theirsRec, em, et, rule)
			if hashLess(mEnt, tEnt) {
				w.mine, w.theirs, w.mEnt, w.tEnt, w.later = mine, theirs, mEnt, tEnt, tEnt
				return w
			}
		}
		t.Fatal("rig: no shape found")
		return w
	}
	check := func(t *testing.T, w world, params types.RevisionMergeParamsData, wantAtPath hash.Hash) {
		t.Helper()
		resp, res := w.p.merge(t, w.mine, w.theirs, params)
		if resp.Status != 200 {
			t.Fatalf("merge: %d %s", resp.Status, errCode(t, resp))
		}
		got := w.p.bindings(t, res.Version)
		if got["notes.txt"] != wantAtPath {
			t.Fatalf("notes.txt = %s; want %s", got["notes.txt"], wantAtPath)
		}
		other := w.mEnt
		if wantAtPath == w.mEnt {
			other = w.tEnt
		}
		if got[keepBothName("notes.txt", other)] != other {
			t.Fatalf("the other side is not kept beside as %s: %v", keepBothName("notes.txt", other), got)
		}
	}

	order := func(extra map[string]any) func(*rulePeer) hash.Hash {
		f := map[string]any{"keep_both_fields": []string{"content"}}
		for k, v := range extra {
			f[k] = v
		}
		return keepRule(t, f)
	}
	t.Run("in the entity, from the rule record", func(t *testing.T) {
		w := build(t, false, hash.Hash{}, order(map[string]any{"keep_both_order": "modified_at"}))
		check(t, w, types.RevisionMergeParamsData{}, w.later)
		w = build(t, false, hash.Hash{}, order(nil))
		check(t, w, types.RevisionMergeParamsData{}, w.mEnt) // no order: the smaller content hash
	})
	t.Run("beside, from the rule record", func(t *testing.T) {
		w := build(t, true, hash.Hash{}, order(map[string]any{"keep_both_order": "modified_at", "keep_both_order_beside": "../x/"}))
		check(t, w, types.RevisionMergeParamsData{}, w.mEnt)
		w = build(t, true, hash.Hash{}, order(map[string]any{"keep_both_order": "modified_at"}))
		check(t, w, types.RevisionMergeParamsData{}, w.mEnt) // the field is not in the entries
	})
	t.Run("beside, from the rule record, two declarations", func(t *testing.T) {
		rec := func(p *rulePeer) hash.Hash {
			return p.put(t, types.TypeRevisionMergeRule, ruleRecordData(
				[]ruleSpec{{Pattern: "*", Strategy: "keep-both"}},
				map[string]any{"keep_both_fields": []string{"content"}, "keep_both_order": "modified_at", "keep_both_order_beside": ".d/"}))
		}
		w := build(t, true, hash.Hash{}, rec)
		check(t, w, types.RevisionMergeParamsData{}, w.later)
	})
}

// REV-RULE-ORDER-IN-THE-STATE and REV-KEEP-BOTH-CONVERGES (4.0; restated
// from the retired REV-RULE-ORDER-FROM-BASE): two peers, the order only in the
// state's record, each merging the
// other's head with no per-call fields → one version, the later declared
// side at the path.
func TestKeepBoth_OrderFromTheBaseConvergesAtTwoPeers(t *testing.T) {
	build := func(p *rulePeer) (mine, theirs, tEnt hash.Hash) {
		rec := p.put(t, types.TypeRevisionMergeRule, ruleRecordData(
			[]ruleSpec{{Pattern: "*", Strategy: "keep-both"}},
			map[string]any{"keep_both_fields": []string{"content"}, "keep_both_order": "modified_at", "keep_both_order_beside": ".d/"}))
		mE := p.put(t, "test/file", map[string]any{"content": "mine"})
		tE := p.put(t, "test/file", map[string]any{"content": "theirs"})
		mh, _ := floorHex(p.hctx.Store, mE)
		th, _ := floorHex(p.hctx.Store, tE)
		mine, theirs, _, tEnt = keepWorld(t, p, map[string]any{"content": "base"},
			map[string]any{"content": "mine"}, map[string]any{"content": "theirs"},
			map[string]hash.Hash{".d/" + mh + "/x": p.put(t, "test/decl", map[string]any{"modified_at": uint64(100)})},
			map[string]hash.Hash{".d/" + th + "/x": p.put(t, "test/decl", map[string]any{"modified_at": uint64(200)})},
			rec)
		return mine, theirs, tEnt
	}
	pa, pb := newRulePeer(), newRulePeer()
	pa.config(t, "all", "*", "source-wins")
	mineA, theirsA, tEnt := build(pa)
	mineB, theirsB, _ := build(pb)
	_, ra := pa.merge(t, mineA, theirsA, types.RevisionMergeParamsData{})
	_, rb := pb.merge(t, theirsB, mineB, types.RevisionMergeParamsData{})
	if ra.Version.IsZero() || ra.Version != rb.Version {
		t.Fatalf("the peers made %s and %s; want one version", ra.Version, rb.Version)
	}
	if got := pa.bindings(t, ra.Version)["notes.txt"]; got != tEnt {
		t.Fatalf("notes.txt = %s; want the later declared side %s", got, tEnt)
	}
}

// floorHex is the full SHA-256 hash, format code included.
func TestFloorHex_IsTheSHA256HashWithItsFormatCode(t *testing.T) {
	p := newRulePeer()
	h := p.put(t, "test/file", map[string]any{"content": "x"})
	got, ok := floorHex(p.hctx.Store, h)
	if !ok || got != hex.EncodeToString(h.Bytes()) || len(got) != 66 {
		t.Fatalf("floorHex = %q", got)
	}
}
