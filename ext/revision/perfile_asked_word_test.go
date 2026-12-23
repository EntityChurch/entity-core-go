package revision

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

func (o *pfOne) mergeAsked(remote hash.Hash, strategy string, dry bool) types.RevisionMergeResultData {
	o.t.Helper()
	// A reference reaches the remote, as a fetch leaves one.
	if err := o.hctx.LocationIndex.Set(tagListPrefix(testPH(o.hctx, "data/"))+"remote", remote); err != nil {
		o.t.Fatal(err)
	}
	p := types.RevisionMergeParamsData{Prefix: "data/", RemoteVersion: remote, Strategy: strategy}
	if dry {
		p.DryRun = &dry
	}
	resp, err := o.h.Handle(context.Background(), makeRequest(o.t, o.hctx, "merge", p))
	if err != nil || resp.Status != 200 {
		o.t.Fatalf("merge %q: %v %v", strategy, resp, err)
	}
	var r types.RevisionMergeResultData
	if err := ecf.Decode(resp.Result.Data, &r); err != nil {
		o.t.Fatal(err)
	}
	return r
}

// A strictly-behind merge whose remote is a sync merge answers
// fast_forward, whatever per-call value it carries (4.2 §4.4.4: `if
// relationship == "behind" and target == remote`; workbench G-21d-1). The
// remote's cover is its two writing versions, so the cover's size is not the
// test. Red before: a call carrying any per-call value answered merged; a
// call carrying none took the early fast-forward and was right.
func TestPerFile_BehindASyncMergeIsAFastForward(t *testing.T) {
	needSpike(t)
	for _, strategy := range []string{"", "three-way", "keep-both", "manual"} {
		for _, dry := range []bool{true, false} {
			o := newPfOne(t)
			base := o.commit(hash.Hash{}, map[string]hash.Hash{"x": o.ent(map[string]any{"v": 0})})
			a := o.commit(base, map[string]hash.Hash{"a.txt": o.ent(map[string]any{"v": "a"})})
			b := o.commit(base, map[string]hash.Hash{"b.txt": o.ent(map[string]any{"v": "b"})})
			m := o.goIn(b, a)
			o.checkout(a)
			if r := o.mergeAsked(m, strategy, dry); r.Status != "fast_forward" || r.Version != m {
				t.Errorf("strategy %q dry %v: %q at %s, want fast_forward at the remote %s", strategy, dry, r.Status, r.Version, m)
			}
			if head := o.head(); dry && head != a || !dry && head != m {
				t.Errorf("strategy %q dry %v: head %s", strategy, dry, head)
			}
		}
	}
}

// A call whose per-call values decide nothing answers the sync merge's
// state: a peer's own configuration does not resolve under it (4.2 §4.4.4:
// `if asked is not empty: asked_decisions … elif len(N) > 1:
// own_resolution`; §5.1, "Nothing decided, no version: the answer is the
// sync merge's"). The rule record leaves p open (manual); the peer's own
// per-path three-way would resolve it by fields. Control: the call with no
// per-call value gets the peer's write on top. Red before: `manual` on the
// call was resolved by the peer's own three-way.
func TestPerFile_AnAskedMergeNeverFallsToOwnResolution(t *testing.T) {
	needSpike(t)
	for _, strategy := range []string{"", "manual"} {
		o := newPfOne(t)
		cfg := makeMergeConfigRequest(t, o.hctx, types.RevisionMergeConfigParamsData{Scope: "path", Name: "p", Action: "set",
			Config: &types.RevisionMergeConfigData{Pattern: "p", Strategy: "three-way"}})
		if resp, err := o.h.Handle(context.Background(), cfg); err != nil || resp.Status != 200 {
			t.Fatalf("merge-config: %v %v", resp, err)
		}
		base := o.commit(hash.Hash{}, map[string]hash.Hash{"p": o.ent(map[string]any{"x": 0, "y": 0}), mergeRulePath: o.rule("manual", "")})
		a := o.commit(base, map[string]hash.Hash{"p": o.ent(map[string]any{"x": 1, "y": 0})})
		b := o.commit(base, map[string]hash.Hash{"p": o.ent(map[string]any{"x": 0, "y": 1})})
		o.checkout(a)
		r := o.mergeAsked(b, strategy, false)
		head := o.head()
		open := o.record(head, "p") != nil
		if strategy == "" {
			if r.Status != "merged" || open || o.entryOf(head).Derived {
				t.Errorf("control, no per-call value: %q open %v derived %v; want merged, the peer's own write on top", r.Status, open, o.entryOf(head).Derived)
			}
			continue
		}
		if r.Status != "merged_with_conflicts" || !open || !o.entryOf(head).Derived {
			t.Errorf("call %q decides nothing: %q open %v derived %v; want merged_with_conflicts, the sync merge's derived version, p open", strategy, r.Status, open, o.entryOf(head).Derived)
		}
	}
}
