//go:build mut_innerresult

package revision

// FOLLOWING Am. 12 §23.2's three rows (§23.8): the virtual base binds the
// inner merge's whole result. §23.2 is not built: it holds a 5-peer mesh
// apart where §22.4 does not (go -16-d). The rows are kept so the rule they
// encode stays runnable; they pass only under its tag, and the first is red
// under go's repair as well:
//
//	go test -tags mut_innerresult -run 'TestAm12_' ./ext/revision/

import (
	"context"
	"fmt"
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// samePath builds G-16a-1's shape under a rule record binding strategy: R
// binds doc = z; P writes x, Q writes y; S1 and S2 each merge P and Q and
// bind what that merge binds (low at doc, and high beside it under
// keep-both). The rig finds the shape in which the member holding high has
// the smaller version hash, so a smallest-hash base differs from the inner
// result at doc.
type samePath struct {
	p         *rulePeer
	c         crissCross
	low, high hash.Hash
	copyPath  string
}

func newSamePath(t *testing.T, strategy string) samePath {
	t.Helper()
	for i := 0; i < 64; i++ {
		p := newRulePeer()
		ent := func(s string) hash.Hash { return p.put(t, "test/file", map[string]any{"content": s}) }
		z, x, y, n := ent("z"), ent("x"), ent("y"), p.put(t, "test/file", map[string]any{"n": i})
		rule := p.put(t, types.TypeRevisionMergeRule, ruleRecordData([]ruleSpec{{Pattern: "*", Strategy: strategy}}, nil))
		low, high := lowHigh(x, y)
		res := map[string]hash.Hash{"doc": low, mergeRulePath: rule, "n": n}
		copyPath := ""
		if strategy == "keep-both" {
			copyPath = keepBothName("doc", high)
			res[copyPath] = high
		}
		c := newCrissCross(t, p,
			map[string]hash.Hash{"doc": z, mergeRulePath: rule, "n": n},
			map[string]hash.Hash{"doc": x, mergeRulePath: rule, "n": n},
			map[string]hash.Hash{"doc": y, mergeRulePath: rule, "n": n},
			res)
		highMember := c.pv
		if high == y {
			highMember = c.qv
		}
		lowMember := c.qv
		if highMember == c.qv {
			lowMember = c.pv
		}
		if !hashLess(highMember, lowMember) {
			continue
		}
		return samePath{p: p, c: c, low: low, high: high, copyPath: copyPath}
	}
	t.Fatal("rig: no shape in 64 with the member holding high first in version order")
	return samePath{}
}

// later is s's bindings with edits applied, as a version on top of s.
func (sp samePath) later(t *testing.T, s hash.Hash, bind map[string]hash.Hash, edits map[string]hash.Hash) hash.Hash {
	t.Helper()
	next := map[string]hash.Hash{}
	for k, v := range bind {
		next[k] = v
	}
	for k, v := range edits {
		next[k] = v
	}
	return sp.p.version(t, next, s)
}

// REV-CRISS-CROSS-SAME-PATH: G-16a-1's shape at one path. Both sides
// resolved doc alike; a later edit x' on one side. Under keep-both: x' at
// doc, high beside it unchanged, no new copy. Under manual: x' at doc, no
// conflict. Both merge directions.
func TestAm12_RevCrissCrossSamePath(t *testing.T) {
	for _, strategy := range []string{"keep-both", "manual"} {
		sp := newSamePath(t, strategy)
		x2 := sp.p.put(t, "test/file", map[string]any{"content": "x'"})
		s1b := sp.later(t, sp.c.s1, sp.c.s1Bind, map[string]hash.Hash{"doc": x2})
		if ba := mergeBase(sp.p.hctx.Store, s1b, sp.c.s2); len(ba.members) != 2 {
			t.Fatalf("%s rig: M = %v, want {P, Q}", strategy, ba.members)
		}
		want := map[string]hash.Hash{}
		for k, v := range sp.c.s1Bind {
			want[k] = v
		}
		want["doc"], want["s2"] = x2, sp.c.s2Bind["s2"]
		for _, dir := range [][2]hash.Hash{{s1b, sp.c.s2}, {sp.c.s2, s1b}} {
			resp, res := sp.p.merge(t, dir[0], dir[1], types.RevisionMergeParamsData{})
			if resp.Status != 200 || res.Status != "merged" {
				t.Fatalf("%s: merge %d %+v; want merged, no conflict", strategy, resp.Status, res)
			}
			if got := sp.p.bindings(t, res.Version); fmt.Sprint(got) != fmt.Sprint(want) {
				t.Fatalf("%s: merged %v; want %v (x' at doc, nothing new beside it)", strategy, got, want)
			}
		}
	}
}

// REV-VIRTUAL-BASE-KEEPS-A-RESOLUTION: the same criss-cross under
// keep-both; one side deletes the copy after its merge, the other is
// unchanged. The result binds no copy, and there is no conflict.
func TestAm12_RevVirtualBaseKeepsAResolution(t *testing.T) {
	sp := newSamePath(t, "keep-both")
	if _, err := sp.p.hctx.Store.Put(types.CanonicalDeletionMarker()); err != nil {
		t.Fatal(err)
	}
	s1b := sp.later(t, sp.c.s1, sp.c.s1Bind, map[string]hash.Hash{sp.copyPath: types.CanonicalDeletionMarkerHash()})
	for _, dir := range [][2]hash.Hash{{s1b, sp.c.s2}, {sp.c.s2, s1b}} {
		resp, res := sp.p.merge(t, dir[0], dir[1], types.RevisionMergeParamsData{})
		if resp.Status != 200 || res.Status != "merged" {
			t.Fatalf("merge %d %+v; want merged, no conflict", resp.Status, res)
		}
		got := sp.p.bindings(t, res.Version)
		if h, ok := got[sp.copyPath]; ok && !types.IsDeletionMarker(h) {
			t.Fatalf("merged binds %s at %s; the deleted copy came back", h, sp.copyPath)
		}
		if got["doc"] != sp.low {
			t.Fatalf("merged doc = %s; want low %s", got["doc"], sp.low)
		}
	}
}

// REV-VIRTUAL-BASE-IS-THE-INNER-RESULT (replaces REV-VIRTUAL-BASE-INVENTS-
// NOTHING): an inner merge with a keep-both conflict (P and Q wrote doc two
// ways over R's): the virtual base binds low at doc and high beside it. A
// path one member added and the other did not is in the base.
func TestAm12_RevVirtualBaseIsTheInnerResult(t *testing.T) {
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
	want := map[string]hash.Hash{"doc": low, keepBothName("doc", high): high, mergeRulePath: rule, "only": only}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("virtual base binds %v; want %v (low at doc, high beside it)", got, want)
	}
}
