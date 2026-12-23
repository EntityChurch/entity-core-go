package revision

// FOLLOWING Am. 11 (§22): a merge decides from content, never from a
// version hash, and a criss-cross merges against a recursive virtual base.
// The five rows of §22.7, in process. Each is red under its mutation:
//
//	go test -tags mut_versionrank  -run 'TestAm11_' ./ext/revision/   # the two §22.3 rows
//	go test -tags mut_smallestbase -run 'TestAm11_' ./ext/revision/   # the three §22.4 rows

import (
	"bytes"
	"context"
	"fmt"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

func lowHigh(a, b hash.Hash) (low, high hash.Hash) {
	if hashLess(b, a) {
		return b, a
	}
	return a, b
}

// REV-KEEP-BOTH-BY-CONTENT (4.0: keep-both from the state's rule record, a
// per-call value never reaching a sync merge): concurrent writes X, Y at one path, merged
// through three different orders (one per peer, each with a third,
// disjoint write W): one entity at the path at every peer, the smaller
// content hash; the other beside it under one name. The rig finds a shape in
// which some peer's last merge meets the two writes with their version
// hashes in the opposite order to their content hashes, so the version-hash
// rank cannot pass it.
func TestAm11_RevKeepBothByContent(t *testing.T) {
	var kb types.RevisionMergeParamsData
	for i := 0; i < 64; i++ {
		p := newRulePeer()
		ent := func(s string) hash.Hash { return p.put(t, "test/file", map[string]any{"content": s, "n": i}) }
		x, y, w := ent("x"), ent("y"), ent("w")
		rule := keepRule(t, nil)(p)
		b := p.version(t, map[string]hash.Hash{"doc": ent("base"), mergeRulePath: rule})
		vx := p.version(t, map[string]hash.Hash{"doc": x, mergeRulePath: rule}, b)
		vy := p.version(t, map[string]hash.Hash{"doc": y, mergeRulePath: rule}, b)
		vw := p.version(t, map[string]hash.Hash{"doc": ent("base"), "w": w, mergeRulePath: rule}, b)
		low, high := lowHigh(x, y)

		// Three peers, three orders. Each pair is (mine, theirs).
		orders := [][2][2]hash.Hash{
			{{vx, vy}, {hash.Hash{}, vw}}, // (X·Y)·W
			{{vx, vw}, {hash.Hash{}, vy}}, // (X·W)·Y
			{{vy, vw}, {hash.Hash{}, vx}}, // (Y·W)·X
		}
		discriminates := false
		var roots []hash.Hash
		for _, o := range orders {
			_, first := p.merge(t, o[0][0], o[0][1], kb)
			if first.Version.IsZero() {
				t.Fatalf("first merge: %+v", first)
			}
			// The merge that meets both writes, and the version holding each.
			mx, my := o[0][0], o[0][1]
			if o[1][1] == vy {
				mx, my = first.Version, vy
			} else if o[1][1] == vx {
				mx, my = vx, first.Version
			}
			if hashLess(mx, my) != (low == x) {
				discriminates = true // the smaller version holds high
			}
			_, last := p.merge(t, first.Version, o[1][1], kb)
			if last.Version.IsZero() {
				t.Fatalf("second merge: %+v", last)
			}
			got := p.bindings(t, last.Version)
			if got["doc"] != low {
				t.Fatalf("order %d: doc = %s; want low, the smaller content hash %s", len(roots), got["doc"], low)
			}
			if got[keepBothName("doc", high)] != high {
				t.Fatalf("order %d: high is not beside as %s: %v", len(roots), keepBothName("doc", high), got)
			}
			if got[conflictsDir+"doc"].IsZero() {
				t.Fatalf("order %d: no record at %sdoc: %v", len(roots), conflictsDir, got)
			}
			if len(got) != 5 {
				t.Fatalf("order %d: %d bindings, want doc, its one kept copy, its record, w and the rule: %v", len(roots), len(got), got)
			}
			v, _ := loadVersion(p.hctx, last.Version)
			roots = append(roots, v.Root)
		}
		if roots[0] != roots[1] || roots[1] != roots[2] {
			t.Fatalf("three orders, three roots: %v", roots)
		}
		if discriminates {
			return
		}
	}
	t.Fatal("rig: no shape in 64 where a version-hash rank would keep high")
}

// REV-CONFLICT-SIDE-BY-CONTENT (4.0, restated): one open conflict reached by
// two pairs of heads whose version-hash order is opposite: one entity at the
// path in every result, `low` (§2.2's display), and one record showing it and
// naming both writes. The 3.21 arms retire: source-wins and target-wins in a
// sync merge leave the path open (§5.1), and caller_side is gone (§2.2).
func TestAm11_RevConflictSideByContent(t *testing.T) {
	p := newRulePeer()
	x := p.put(t, "test/file", map[string]any{"content": "x"})
	y := p.put(t, "test/file", map[string]any{"content": "y"})
	low, _ := lowHigh(x, y)
	b := p.version(t, map[string]hash.Hash{"doc": p.put(t, "test/file", map[string]any{"content": "base"})})

	// Pairs (vx, vy) that differ only in a disjoint path, until two have
	// opposite version-hash orders.
	type pair struct{ vx, vy hash.Hash }
	var pairs []pair
	seen := map[bool]bool{}
	for i := 0; len(pairs) < 2 && i < 64; i++ {
		other := p.put(t, "test/file", map[string]any{"n": i})
		vx := p.version(t, map[string]hash.Hash{"doc": x, "o": other}, b)
		vy := p.version(t, map[string]hash.Hash{"doc": y, "o": other}, b)
		if k := hashLess(vx, vy); !seen[k] {
			seen[k] = true
			pairs = append(pairs, pair{vx, vy})
		}
	}
	if len(pairs) < 2 {
		t.Fatal("rig: no two pairs with opposite version orders")
	}
	for i, pr := range pairs {
		for _, mineIsX := range []bool{true, false} {
			mine, theirs := pr.vx, pr.vy
			if !mineIsX {
				mine, theirs = pr.vy, pr.vx
			}
			resp, res := p.merge(t, mine, theirs, types.RevisionMergeParamsData{})
			if resp.Status != 200 {
				t.Fatalf("pair %d: merge %d", i, resp.Status)
			}
			got := p.bindings(t, res.Version)
			if got["doc"] != low {
				t.Fatalf("pair %d (version order %v, mine=x %v): doc = %s; want low %s", i, hashLess(pr.vx, pr.vy), mineIsX, got["doc"], low)
			}
			ent, ok := p.hctx.Store.Get(got[conflictsDir+"doc"])
			c, isRec := FrontierConflictFromEntity(ent)
			if !ok || !isRec {
				t.Fatalf("pair %d: no record at %sdoc in the version", i, conflictsDir)
			}
			names := map[hash.Hash]hash.Hash{}
			for _, m := range c.Frontier {
				names[m.Entity] = m.Version
			}
			if c.Shown != low || len(c.Frontier) != 2 || names[x] != pr.vx || names[y] != pr.vy {
				t.Fatalf("pair %d: record shows %s, frontier %+v; want low %s shown and both writes, each with its version", i, c.Shown, c.Frontier, low)
			}
		}
	}
}

// crissCross builds §22.4's shape: R; P and Q each from R; S1 and S2 each
// with parents {P, Q}, binding res, and one disjoint path each so they are
// two versions. M for any descendants of S1 and S2 is {P, Q}.
type crissCross struct {
	p              *rulePeer
	r, pv, qv      hash.Hash
	s1, s2         hash.Hash
	s1Bind, s2Bind map[string]hash.Hash
}

func newCrissCross(t *testing.T, p *rulePeer, rb, pb, qb, res map[string]hash.Hash) crissCross {
	t.Helper()
	c := crissCross{p: p}
	c.r = p.version(t, rb)
	c.pv = p.version(t, pb, c.r)
	c.qv = p.version(t, qb, c.r)
	c.s1Bind, c.s2Bind = map[string]hash.Hash{}, map[string]hash.Hash{}
	for k, v := range res {
		c.s1Bind[k], c.s2Bind[k] = v, v
	}
	c.s1Bind["s1"] = p.put(t, "test/file", map[string]any{"side": 1})
	c.s2Bind["s2"] = p.put(t, "test/file", map[string]any{"side": 2})
	c.s1 = p.version(t, c.s1Bind, c.pv, c.qv)
	c.s2 = p.version(t, c.s2Bind, c.pv, c.qv)
	return c
}

// REV-CRISS-CROSS-VIRTUAL-BASE: M = {P, Q}; A and B written concurrently
// (at P and at Q, two paths) and resolved on both sides; a later edit A' on
// one side. The merge binds A', with no conflict and no copy. The rig finds
// the shape in which Q, the member holding B and not A, has the smaller
// version hash: a smallest-hash base sees `a` changed on both sides and,
// under keep-both, keeps the superseded A beside A'.
func TestAm11_RevCrissCrossVirtualBase(t *testing.T) {
	for i := 0; i < 64; i++ {
		p := newRulePeer()
		ent := func(s string) hash.Hash { return p.put(t, "test/file", map[string]any{"content": s}) }
		a, bb, a2, n := ent("A"), ent("B"), ent("A'"), p.put(t, "test/file", map[string]any{"n": i})
		c := newCrissCross(t, p,
			map[string]hash.Hash{"n": n},
			map[string]hash.Hash{"n": n, "a": a},
			map[string]hash.Hash{"n": n, "b": bb},
			map[string]hash.Hash{"n": n, "a": a, "b": bb})
		if !hashLess(c.qv, c.pv) {
			continue
		}
		later := map[string]hash.Hash{}
		for k, v := range c.s1Bind {
			later[k] = v
		}
		later["a"] = a2
		s1b := p.version(t, later, c.s1)
		if ba := mergeBase(p.hctx.Store, s1b, c.s2); len(ba.members) != 2 {
			t.Fatalf("rig: M = %v, want {P, Q}", ba.members)
		}
		resp, res := p.merge(t, s1b, c.s2, types.RevisionMergeParamsData{Strategy: "keep-both"})
		if resp.Status != 200 || res.Status != "merged" {
			t.Fatalf("merge %d %+v; want merged, no conflict", resp.Status, res)
		}
		got := p.bindings(t, res.Version)
		want := map[string]hash.Hash{"n": n, "a": a2, "b": bb, "s1": c.s1Bind["s1"], "s2": c.s2Bind["s2"]}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("merged %v; want %v (A', no copy)", got, want)
		}
		return
	}
	t.Fatal("rig: no shape in 64 with Q before P in version order")
}

// REV-VIRTUAL-BASE-INVENTS-NOTHING: an inner merge with a conflict (P and Q
// wrote `doc` two ways over R's `doc`, under keep-both): the virtual base
// binds R's entity there, and no `.keep-both-` path. A path one member added
// and the other did not is in the base.
func TestAm11_RevVirtualBaseInventsNothing(t *testing.T) {
	p := newRulePeer()
	ent := func(s string) hash.Hash { return p.put(t, "test/file", map[string]any{"content": s}) }
	z, x, y, only := ent("z"), ent("x"), ent("y"), ent("only")
	rule := p.put(t, types.TypeRevisionMergeRule, ruleRecordData([]ruleSpec{{Pattern: "*", Strategy: "keep-both"}}, nil))
	low, high := lowHigh(x, y)
	c := newCrissCross(t, p,
		map[string]hash.Hash{"doc": z, mergeRulePath: rule},
		map[string]hash.Hash{"doc": x, mergeRulePath: rule, "only": only},
		map[string]hash.Hash{"doc": y, mergeRulePath: rule},
		map[string]hash.Hash{"doc": low, keepBothName("doc", high): high, mergeRulePath: rule, "only": only})
	base, err := resolveMergeBase(context.Background(), p.hctx.Store, p.hctx, "data/", c.s1, c.s2)
	if err != nil {
		t.Fatal(err)
	}
	if !base.virtual {
		t.Fatalf("base %s is not virtual", base.name)
	}
	got := mustCollectBindings(p.hctx.Store, base.root, "")
	want := map[string]hash.Hash{"doc": z, mergeRulePath: rule, "only": only}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("virtual base binds %v; want %v (R's doc, nothing beside it)", got, want)
	}
}

// REV-VIRTUAL-BASE-ORDER: M of four members over three roots (m1 and m5
// share one and count once). The virtual base is one root and one name from
// either side, it is {root, parents: sorted(M)}, it holds what every member
// adds, and find-ancestor answers that name.
func TestAm11_RevVirtualBaseOrder(t *testing.T) {
	p := newRulePeer()
	ent := func(s string) hash.Hash { return p.put(t, "test/file", map[string]any{"content": s}) }
	r := p.version(t, map[string]hash.Hash{"a": ent("a0")})
	r2 := p.version(t, map[string]hash.Hash{"a": ent("a0"), "z": ent("z")})
	m1 := p.version(t, map[string]hash.Hash{"a": ent("a0"), "x": ent("x")}, r)
	m2 := p.version(t, map[string]hash.Hash{"a": ent("a0"), "y": ent("y")}, r)
	m3 := p.version(t, map[string]hash.Hash{"a": ent("a3")}, r)
	m5 := p.version(t, map[string]hash.Hash{"a": ent("a0"), "x": ent("x")}, r2)
	all := []hash.Hash{m1, m2, m3, m5}
	tip := map[string]hash.Hash{"a": ent("a3"), "x": ent("x"), "y": ent("y")}
	tip["s"] = ent("1")
	s1 := p.version(t, tip, all...)
	tip["s"] = ent("2")
	s2 := p.version(t, tip, all...)
	if ba := mergeBase(p.hctx.Store, s1, s2); len(ba.members) != 4 {
		t.Fatalf("rig: M = %v, want four members", ba.members)
	}
	b1, err := resolveMergeBase(context.Background(), p.hctx.Store, p.hctx, "data/", s1, s2)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := resolveMergeBase(context.Background(), p.hctx.Store, p.hctx, "data/", s2, s1)
	if err != nil {
		t.Fatal(err)
	}
	if b1 != b2 {
		t.Fatalf("two sides, two bases: %+v, %+v", b1, b2)
	}
	if b1.name != virtualName(b1.root, all) {
		t.Fatalf("name %s is not {root, sorted(M)}", b1.name)
	}
	want := map[string]hash.Hash{"a": ent("a3"), "x": ent("x"), "y": ent("y")}
	if got := mustCollectBindings(p.hctx.Store, b1.root, ""); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("virtual base binds %v; want %v", got, want)
	}
	// find-ancestor answers for versions in the prefix's history.
	if err := p.hctx.LocationIndex.Set(headPath(testPH(p.hctx, "data/")), s1); err != nil {
		t.Fatal(err)
	}
	keepOnBranch(t, p.hctx, "data/", "theirs", s2)
	resp := doRev(t, p.h, p.hctx, "find-ancestor", types.RevisionAncestorParamsData{Prefix: "data/", VersionA: s1, VersionB: s2})
	if resp.Status != 200 {
		t.Fatalf("find-ancestor %d", resp.Status)
	}
	res, err := types.RevisionAncestorResultDataFromEntity(resp.Result)
	if err != nil {
		t.Fatal(err)
	}
	if res.Ancestor != b1.name {
		t.Fatalf("find-ancestor = %s; want the virtual base %s", res.Ancestor, b1.name)
	}
}

// §22.3 reads the FLOOR format (R-16f-1; rust's
// am11_low_is_read_in_the_floor_format): X homed at SHA-384 with the smaller
// floor-format hash and the larger own bytes (its algorithm code 0x01 sorts
// after every SHA-256 hash), Y at SHA-256. X is `low`: it keeps the path, and
// Y is kept beside it. Red when the order compares the bytes as homed.
func TestAm11_LowIsReadInTheFloorFormat(t *testing.T) {
	var kb types.RevisionMergeParamsData // 4.0: keep-both is the state's rule record
	p := newRulePeer()
	rule := keepRule(t, nil)(p)
	// put384 stores the entity homed at SHA-384 and returns that hash and its
	// floor-format hash, derived here, not by the code under test.
	put384 := func(data any) (homed, floor hash.Hash) {
		raw, err := ecf.Encode(data)
		if err != nil {
			t.Fatal(err)
		}
		e, err := entity.NewEntityFormat(hash.AlgorithmSHA384, "test/file", cbor.RawMessage(raw))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.hctx.Store.Put(e); err != nil {
			t.Fatal(err)
		}
		f, err := hash.ComputeFormat(hash.AlgorithmSHA256, e.Type, e.Data)
		if err != nil {
			t.Fatal(err)
		}
		return e.ContentHash, f
	}
	y := p.put(t, "test/file", map[string]any{"content": "y"})
	var x hash.Hash
	for i := 0; i < 256 && x.IsZero(); i++ {
		if c, f := put384(map[string]any{"content": "x", "n": i}); bytes.Compare(f.Bytes(), y.Bytes()) < 0 {
			x = c
		}
	}
	if x.IsZero() {
		t.Fatal("rig: no SHA-384 entity in 256 whose floor hash sorts below y")
	}
	if !hashLess(y, x) {
		t.Fatal("rig: x's own bytes must sort after y's, or the row does not discriminate")
	}
	b := p.version(t, map[string]hash.Hash{"doc": p.put(t, "test/file", map[string]any{"content": "base"}), mergeRulePath: rule})
	vx := p.version(t, map[string]hash.Hash{"doc": x, mergeRulePath: rule}, b)
	vy := p.version(t, map[string]hash.Hash{"doc": y, mergeRulePath: rule}, b)
	for _, o := range [][2]hash.Hash{{vx, vy}, {vy, vx}} {
		_, res := p.merge(t, o[0], o[1], kb)
		if res.Version.IsZero() {
			t.Fatalf("merge: %+v", res)
		}
		got := p.bindings(t, res.Version)
		if got["doc"] != x {
			t.Fatalf("doc = %s; want x %s, the smaller floor-format hash (y %s)", got["doc"], x, y)
		}
		if got[keepBothName("doc", y)] != y {
			t.Fatalf("y is not beside as %s: %v", keepBothName("doc", y), got)
		}
	}
}
