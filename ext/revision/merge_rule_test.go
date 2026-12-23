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

// ruleWorld builds, at one peer, base → {mine, theirs}: `doc` and `other`
// each changed one field two ways on both sides (a three-way conflict at
// both paths), and the base binding at ruleAt whatever rule returns (nothing
// when it returns zero).
func ruleWorld(t *testing.T, p *rulePeer, ruleAt string, rule func(*rulePeer) hash.Hash) (base, mine, theirs hash.Hash) {
	t.Helper()
	doc := func(v string) hash.Hash { return p.put(t, "test/doc", map[string]string{"x": v}) }
	bb := map[string]hash.Hash{"doc": doc("base"), "other": doc("obase")}
	if rule != nil {
		if r := rule(p); !r.IsZero() {
			bb[ruleAt] = r
		}
	}
	base = p.version(t, bb)
	withRule := func(m map[string]hash.Hash) map[string]hash.Hash {
		if r, ok := bb[ruleAt]; ok {
			m[ruleAt] = r
		}
		return m
	}
	mine = p.version(t, withRule(map[string]hash.Hash{"doc": doc("mine"), "other": doc("omine")}), base)
	theirs = p.version(t, withRule(map[string]hash.Hash{"doc": doc("theirs"), "other": doc("otheirs")}), base)
	return
}

// twoPeers merges the same pair of heads at two peers configured
// differently (A: source-wins everywhere; B: target-wins everywhere), each
// merging the other's head, and returns both versions.
func twoPeers(t *testing.T, ruleAt string, rule func(*rulePeer) hash.Hash) (a, b hash.Hash, pa *rulePeer) {
	t.Helper()
	pa, pb := newRulePeer(), newRulePeer()
	pa.config(t, "all", "*", "source-wins")
	pb.config(t, "all", "*", "target-wins")
	_, mineA, theirsA := ruleWorld(t, pa, ruleAt, rule)
	_, mineB, theirsB := ruleWorld(t, pb, ruleAt, rule)
	if mineA != mineB || theirsA != theirsB {
		t.Fatal("rig: the two peers built different DAGs")
	}
	respA, ra := pa.merge(t, mineA, theirsA, types.RevisionMergeParamsData{})
	respB, rb := pb.merge(t, theirsB, mineB, types.RevisionMergeParamsData{})
	if respA.Status != 200 || respB.Status != 200 {
		t.Fatalf("merges: %d %s, %d %s", respA.Status, errCode(t, respA), respB.Status, errCode(t, respB))
	}
	return ra.Version, rb.Version, pa
}

// REV-RULE-FROM-BASE (FOLLOWING R-4 §4.3, §6): two peers with different
// peer-local configs merge one pair of heads whose base binds a .merge-rule
// deciding `doc`: one version. Arm 2: `other`, which no entry matches, takes
// the default three-way at both (each peer's config would decide it
// differently): still one version. Arm 3: an entity of another type at
// .merge-rule, and a record at notes/.merge-rule: neither is read, two
// versions. Control: no rule record, two versions.
func TestRuleRecord_FromTheBaseDecidesAtBothPeers(t *testing.T) {
	record := func(p *rulePeer) hash.Hash {
		return p.put(t, types.TypeRevisionMergeRule, ruleRecordData([]ruleSpec{{Pattern: "doc", Strategy: "source-wins"}}, nil))
	}
	a, b, pa := twoPeers(t, mergeRulePath, record)
	if a != b {
		t.Fatalf("with a rule record in the base the peers made %s and %s; want one version", a, b)
	}
	// Arm 2: `other` stayed a conflict under the default three-way at A
	// (A's own config would have taken a side).
	got := pa.bindings(t, a)
	if got["doc"].IsZero() {
		t.Fatal("doc unbound")
	}

	ctrlA, ctrlB, _ := twoPeers(t, mergeRulePath, nil)
	if ctrlA == ctrlB {
		t.Fatal("control: with no rule record the differently configured peers made one version; the rig does not discriminate")
	}
	wrongType := func(p *rulePeer) hash.Hash {
		return p.put(t, "test/doc", ruleRecordData([]ruleSpec{{Pattern: "doc", Strategy: "source-wins"}}, nil))
	}
	if a, b, _ := twoPeers(t, mergeRulePath, wrongType); a == b {
		t.Fatal("arm 3: an entity of another type at .merge-rule was read as a rule record")
	}
	if a, b, _ := twoPeers(t, "notes/.merge-rule", record); a == b {
		t.Fatal("arm 3: a rule record at notes/.merge-rule was read")
	}
}

// §11.2: a record whose `rules` is malformed is still a record — every path
// takes the default three-way, never peer-local config — so the peers agree.
// An entry with no strategy, an unknown strategy, or an invalid pattern is
// skipped, and so is one whose deletion_resolution is not one of §2.3's four.
func TestRuleRecord_MalformedRulesAreStillARecord(t *testing.T) {
	for name, data := range map[string]any{
		"rules not an array": map[string]any{"rules": "three-way"},
		"data not a map":     "a string",
		"entries skipped": ruleRecordData([]any{
			ruleSpec{Pattern: "doc"},
			ruleSpec{Pattern: "doc", Strategy: "bogus"},
			ruleSpec{Pattern: "d*c*", Strategy: "source-wins"},
			ruleSpec{Pattern: "doc", Strategy: "source-wins", DeletionResolution: "system/x"},
			"not a map",
		}, nil),
	} {
		data := data
		t.Run(name, func(t *testing.T) {
			a, b, _ := twoPeers(t, mergeRulePath, func(p *rulePeer) hash.Hash { return p.put(t, types.TypeRevisionMergeRule, data) })
			if a != b {
				t.Fatalf("%s: the peers made %s and %s; a malformed record is still a record", name, a, b)
			}
		})
	}
}

// REV-RULE-MARKER-1 (§13.1): a deletion marker at .merge-rule in the base is
// no record — step 0 is skipped, never 409 — so peer-local config decides.
func TestRuleRecord_ADeletionMarkerIsNoRecord(t *testing.T) {
	marker := func(p *rulePeer) hash.Hash {
		m := types.CanonicalDeletionMarkerHash()
		e, _ := entity.NewEntity(types.TypeDeletionMarker, cbor.RawMessage{0xa0})
		p.hctx.Store.Put(e)
		return m
	}
	a, b, _ := twoPeers(t, mergeRulePath, marker)
	if a == b {
		t.Fatal("a deletion marker at .merge-rule was read as a record")
	}
}

// §11.2: the base binds .merge-rule and its entity is not held → 409
// shallow_history naming the merge base, never skipped.
func TestRuleRecord_NotHeldIsShallowHistoryNamingTheBase(t *testing.T) {
	p := newRulePeer()
	absent, _ := entity.NewEntity(types.TypeRevisionMergeRule, cbor.RawMessage{0xa0})
	base, mine, theirs := ruleWorld(t, p, mergeRulePath, func(*rulePeer) hash.Hash { return absent.ContentHash })
	resp, _ := p.merge(t, mine, theirs, types.RevisionMergeParamsData{})
	if v, ok := shallowVersion(resp); !ok || v != base {
		t.Fatalf("merge: %d %s; want 409 shallow_history naming the base", resp.Status, errCode(t, resp))
	}
}

// REV-RULE-NAMES-NO-HANDLER ⛔ (R-4 item 5): entries naming a handler — the
// sentinel with a path, a handler member on a built-in strategy, a
// deletion_resolution that is a path — are skipped. The installed handler
// receives no merge-request, and the result equals the record without them.
func TestRuleRecord_NamesNoHandler(t *testing.T) {
	called := 0
	withHandler := func(p *rulePeer) {
		p.hctx.Execute = func(_ context.Context, _ string, _ string, _ entity.Entity, _ ...handler.ExecuteOption) (*handler.Response, error) {
			called++
			e, _ := types.RevisionMergeResponseData{Resolved: false}.ToEntity()
			return &handler.Response{Status: 200, Result: e}, nil
		}
		storeEntity(t, p.hctx, mergeConfigPathScope("h"), types.TypeRevisionMergeConfig,
			types.RevisionMergeConfigData{Pattern: "zzz", Strategy: "handler", Handler: "system/merge-driver"})
	}
	build := func(rules []ruleSpec) (hash.Hash, *rulePeer) {
		p := newRulePeer()
		withHandler(p)
		_, mine, theirs := ruleWorld(t, p, mergeRulePath, func(p *rulePeer) hash.Hash {
			return p.put(t, types.TypeRevisionMergeRule, ruleRecordData(rules, nil))
		})
		resp, res := p.merge(t, mine, theirs, types.RevisionMergeParamsData{})
		if resp.Status != 200 {
			t.Fatalf("merge: %d %s", resp.Status, errCode(t, resp))
		}
		return res.Version, p
	}
	tail := ruleSpec{Pattern: "*", Strategy: "target-wins"}
	got, gp := build([]ruleSpec{
		{Pattern: "doc", Strategy: "handler", Handler: "system/merge-driver"},
		{Pattern: "doc", Strategy: "source-wins", Handler: "system/merge-driver"},
		{Pattern: "doc", Strategy: "source-wins", DeletionResolution: "system/merge-driver"},
		tail,
	})
	if called != 0 {
		t.Fatalf("the installed handler received %d merge-request(s) from a rule record", called)
	}
	want, wp := build([]ruleSpec{tail})
	// The records differ, so the versions do; what the merge decided is the
	// bindings outside .merge-rule.
	gb, wb := gp.bindings(t, got), wp.bindings(t, want)
	delete(gb, mergeRulePath)
	delete(wb, mergeRulePath)
	if len(gb) != len(wb) {
		t.Fatalf("with the handler entries the merge bound %v; without them %v", gb, wb)
	}
	for k, v := range wb {
		if gb[k] != v {
			t.Fatalf("%s: with the handler entries %s; without them %s", k, gb[k], v)
		}
	}
}

// REV-RULE-CHANGES-AT-BASE: A changes .merge-rule after the base; the merge
// reads the base's (old) rule. The next merge, whose base carries the
// change, reads the new one.
func TestRuleRecord_AChangeDecidesFromTheFirstBaseThatHoldsIt(t *testing.T) {
	p := newRulePeer()
	rule := func(s string) hash.Hash {
		return p.put(t, types.TypeRevisionMergeRule, ruleRecordData([]ruleSpec{{Pattern: "doc", Strategy: s}}, nil))
	}
	doc := func(v string) hash.Hash { return p.put(t, "test/doc", map[string]string{"x": v}) }
	oldRule, newRule := rule("source-wins"), rule("target-wins")
	base := p.version(t, map[string]hash.Hash{"doc": doc("base"), mergeRulePath: oldRule})
	mine := p.version(t, map[string]hash.Hash{"doc": doc("mine"), mergeRulePath: newRule}, base)
	theirs := p.version(t, map[string]hash.Hash{"doc": doc("theirs"), mergeRulePath: oldRule}, base)
	_, res := p.merge(t, mine, theirs, types.RevisionMergeParamsData{})
	// Under deterministic, source-wins takes `high` and target-wins `low`:
	// the larger and smaller content hash (FOLLOWING Am. 11 §22.3).
	low := func(a, b hash.Hash) hash.Hash {
		if hashLess(b, a) {
			return b
		}
		return a
	}
	high := func(a, b hash.Hash) hash.Hash {
		if low(a, b) == a {
			return b
		}
		return a
	}
	want := high(doc("mine"), doc("theirs"))
	if got := p.bindings(t, res.Version)["doc"]; got != want {
		t.Fatalf("doc = %s; the base's source-wins takes high, %s", got, want)
	}
	// The next pair's base holds the new rule.
	m1 := res.Version
	merged := p.bindings(t, m1)
	merged["doc"] = doc("mine2")
	mine2 := p.version(t, merged, m1)
	merged["doc"] = doc("theirs2")
	theirs2 := p.version(t, merged, m1)
	_, res2 := p.merge(t, mine2, theirs2, types.RevisionMergeParamsData{})
	want2 := low(doc("mine2"), doc("theirs2"))
	if got := p.bindings(t, res2.Version)["doc"]; got != want2 {
		t.Fatalf("second merge: doc = %s; the new base's target-wins takes low, %s", got, want2)
	}
}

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

// REV-KEEP-BOTH-THREE-WAY-FIRST: equal content, different fields changed →
// one merged record, no kept copy. And §3p.1: a conflict only on a field the
// list does not name → one entity, the conflicting field from the side that
// keeps the path, every other field as the field merge decided.
func TestKeepBoth_FieldMergeFirst(t *testing.T) {
	p := newRulePeer()
	mine, theirs, _, _ := keepWorld(t, p,
		map[string]any{"content": "a", "type": "text", "tag": "x"},
		map[string]any{"content": "a", "type": "text/plain", "tag": "x"},
		map[string]any{"content": "a", "type": "text", "tag": "y"}, nil, nil, hash.Hash{})
	resp, res := p.merge(t, mine, theirs, types.RevisionMergeParamsData{Strategy: "keep-both", KeepBothFields: []string{"content"}})
	if resp.Status != 200 {
		t.Fatalf("merge: %d %s", resp.Status, errCode(t, resp))
	}
	got := p.bindings(t, res.Version)
	if len(got) != 1 {
		t.Fatalf("bindings %v; want one merged record and no kept copy", got)
	}
	ent, _ := p.hctx.Store.Get(got["notes.txt"])
	m, _ := fieldMap(ent.Data)
	if textOf(m["type"]) != "text/plain" || textOf(m["tag"]) != "y" {
		t.Fatalf("merged %v; want type from mine and tag from theirs", ent.Data)
	}

	// §3p.1: both changed `type`, which keep_both_fields does not name.
	q := newRulePeer()
	mine, theirs, mEnt, tEnt := keepWorld(t, q,
		map[string]any{"content": "a", "type": "text", "tag": "x"},
		map[string]any{"content": "a", "type": "text/plain", "tag": "x"},
		map[string]any{"content": "a", "type": "text/markdown", "tag": "y"}, nil, nil, hash.Hash{})
	_, res = q.merge(t, mine, theirs, types.RevisionMergeParamsData{Strategy: "keep-both", KeepBothFields: []string{"content"}})
	got = q.bindings(t, res.Version)
	if len(got) != 1 {
		t.Fatalf("bindings %v; a conflict only outside keep_both_fields keeps nothing beside", got)
	}
	ent, _ = q.hctx.Store.Get(got["notes.txt"])
	m, _ = fieldMap(ent.Data)
	firstType := "text/markdown"
	if hashLess(mine, theirs) {
		firstType = "text/plain"
	}
	_, _ = mEnt, tEnt
	if textOf(m["type"]) != firstType || textOf(m["tag"]) != "y" {
		t.Fatalf("merged type %q tag %q; want type %q from the side with the smaller version, tag y", textOf(m["type"]), textOf(m["tag"]), firstType)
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

// REV-KEEP-BOTH-ORDER, REV-KEEP-BOTH-ORDER-BESIDE (§3r.1): two records
// colliding on `content`, the later declared modified_at on the side the hash
// order ranks second. With the order (per call, or from the base's record)
// the later one keeps the path; without it, low (§22.3). Beside: each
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
		params.Strategy = firstNonEmpty(params.Strategy, "")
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
	kb := types.RevisionMergeParamsData{Strategy: "keep-both", KeepBothFields: []string{"content"}}

	t.Run("in the entity, per call", func(t *testing.T) {
		w := build(t, false, hash.Hash{}, nil)
		p := kb
		p.KeepBothOrder = "modified_at"
		check(t, w, p, w.later)
		w = build(t, false, hash.Hash{}, nil)
		check(t, w, kb, w.mEnt) // no order: low, the smaller content hash
	})
	t.Run("beside, per call", func(t *testing.T) {
		w := build(t, true, hash.Hash{}, nil)
		p := kb
		p.KeepBothOrder, p.KeepBothOrderBeside = "modified_at", ".d/"
		check(t, w, p, w.later) // theirs: smallest key "a" (200) beats "z" (1)
		w = build(t, true, hash.Hash{}, nil)
		p.KeepBothOrderBeside = "../x/"
		check(t, w, p, w.mEnt)
		w = build(t, true, hash.Hash{}, nil)
		p.KeepBothOrderBeside = ""
		check(t, w, p, w.mEnt) // the field is not in the entries
	})
	t.Run("beside, from the base's rule record", func(t *testing.T) {
		rec := func(p *rulePeer) hash.Hash {
			return p.put(t, types.TypeRevisionMergeRule, ruleRecordData(
				[]ruleSpec{{Pattern: "*", Strategy: "keep-both"}},
				map[string]any{"keep_both_fields": []string{"content"}, "keep_both_order": "modified_at", "keep_both_order_beside": ".d/"}))
		}
		w := build(t, true, hash.Hash{}, rec)
		check(t, w, types.RevisionMergeParamsData{}, w.later)
	})
}

// REV-RULE-ORDER-FROM-BASE (Am. 5 §15) and REV-KEEP-BOTH-CONVERGES' beside
// arm: two peers, the order only in the base's record, each merging the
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
