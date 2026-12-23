package revision

// FOLLOWING Am. 13 (§24): an inner merge decides nothing, and keep-both
// never ranks a deletion marker. §24.7's three new rows, in process. Each is
// red under its mutation:
//
//	go test -tags mut_innerdecides   -run 'TestAm13_RevVirtualBaseDecidesNothing' ./ext/revision/
//	go test -tags mut_innerresult    -run 'TestAm13_RevVirtualBaseDecidesNothing' ./ext/revision/
//	go test -tags mut_innerbase      -run 'TestAm13_RevVirtualBaseCleanTake' ./ext/revision/
//	go test -tags mut_keepbothmarker -run 'TestAm13_RevKeepBothFallthroughEditHolds' ./ext/revision/

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// REV-VIRTUAL-BASE-DECIDES-NOTHING: an inner merge whose members both
// changed one path, each change to a different key of one record, so a
// field merge resolves it cleanly. Under keep-both, under the default rule
// (the field merge) and under a peer-local handler that resolves it, the
// virtual base binds the inner base's entity, and no `.keep-both-` path.
// Two callers whose dispatch of the handler differs (one resolves, one is
// refused) name one find-ancestor hash.
func TestAm13_RevVirtualBaseDecidesNothing(t *testing.T) {
	type rig struct {
		name string
		set  func(t *testing.T, p *rulePeer) (rule hash.Hash)
	}
	rigs := []rig{
		{"keep-both", func(t *testing.T, p *rulePeer) hash.Hash {
			return p.put(t, types.TypeRevisionMergeRule, ruleRecordData([]ruleSpec{{Pattern: "*", Strategy: "keep-both"}}, nil))
		}},
		{"three-way (field merge)", func(*testing.T, *rulePeer) hash.Hash { return hash.Hash{} }},
		{"handler", func(t *testing.T, p *rulePeer) hash.Hash {
			storeEntity(t, p.hctx, mergeConfigPathScope("am13"), types.TypeRevisionMergeConfig,
				types.RevisionMergeConfigData{Pattern: "*", Strategy: "handler", Handler: "app/merge/am13"})
			return hash.Hash{}
		}},
	}
	for _, rg := range rigs {
		t.Run(rg.name, func(t *testing.T) {
			p := newRulePeer()
			rec := func(a, b int) hash.Hash { return p.put(t, "test/file", map[string]any{"a": a, "b": b}) }
			z, x, y, xy := rec(0, 0), rec(1, 0), rec(0, 1), rec(1, 1)
			only := p.put(t, "test/file", map[string]any{"content": "only"})
			with := func(m map[string]hash.Hash, rule hash.Hash) map[string]hash.Hash {
				if !rule.IsZero() {
					m[mergeRulePath] = rule
				}
				return m
			}
			rule := rg.set(t, p)
			c := newCrissCross(t, p,
				with(map[string]hash.Hash{"doc": z}, rule),
				with(map[string]hash.Hash{"doc": x, "only": only}, rule),
				with(map[string]hash.Hash{"doc": y}, rule),
				with(map[string]hash.Hash{"doc": xy, "only": only}, rule))

			// Caller A's dispatch of the handler resolves `doc` to xy;
			// caller B's is refused. Outside the handler rig nothing
			// dispatches, and either caller's dispatch is never reached.
			resolves := func(ctx context.Context, uri, op string, params entity.Entity, _ ...handler.ExecuteOption) (*handler.Response, error) {
				ent, err := types.RevisionMergeResponseData{Resolved: true, Entity: xy}.ToEntity()
				if err != nil {
					return nil, err
				}
				return &handler.Response{Status: 200, Result: ent}, nil
			}
			refused := func(context.Context, string, string, entity.Entity, ...handler.ExecuteOption) (*handler.Response, error) {
				return &handler.Response{Status: 403}, nil
			}
			var names []hash.Hash
			for _, exec := range []func(context.Context, string, string, entity.Entity, ...handler.ExecuteOption) (*handler.Response, error){resolves, refused} {
				p.hctx.Execute = exec
				base, err := resolveMergeBase(context.Background(), p.hctx.Store, p.hctx, "data/", c.s1, c.s2)
				if err != nil {
					t.Fatal(err)
				}
				if !base.virtual {
					t.Fatalf("base %s is not virtual", base.name)
				}
				got := mustCollectBindings(p.hctx.Store, base.root, "")
				for k := range got {
					if strings.Contains(k, ".keep-both-") {
						t.Fatalf("virtual base binds %s beside doc: an inner merge keeps nothing", k)
					}
				}
				want := with(map[string]hash.Hash{"doc": z, "only": only}, rule)
				if fmt.Sprint(got) != fmt.Sprint(want) {
					t.Fatalf("virtual base binds %v; want %v (R's doc: the inner merge decides nothing)", got, want)
				}
				names = append(names, base.name)
			}
			if names[0] != names[1] {
				t.Fatalf("two callers name two virtual bases (%s, %s); a virtual base is a function of the DAG alone", names[0], names[1])
			}
		})
	}
}

// REV-VIRTUAL-BASE-CLEAN-TAKE: an inner merge where one member changed a
// path and the other did not, and one member added a path the other does
// not bind: the virtual base binds the change and the addition.
func TestAm13_RevVirtualBaseCleanTake(t *testing.T) {
	p := newRulePeer()
	ent := func(s string) hash.Hash { return p.put(t, "test/file", map[string]any{"content": s}) }
	z, x, only, keep := ent("z"), ent("x"), ent("only"), ent("keep")
	c := newCrissCross(t, p,
		map[string]hash.Hash{"doc": z, "keep": keep},
		map[string]hash.Hash{"doc": x, "keep": keep, "only": only},
		map[string]hash.Hash{"doc": z, "keep": keep},
		map[string]hash.Hash{"doc": x, "keep": keep, "only": only})
	base, err := resolveMergeBase(context.Background(), p.hctx.Store, p.hctx, "data/", c.s1, c.s2)
	if err != nil {
		t.Fatal(err)
	}
	if !base.virtual {
		t.Fatalf("base %s is not virtual", base.name)
	}
	got := mustCollectBindings(p.hctx.Store, base.root, "")
	want := map[string]hash.Hash{"doc": x, "keep": keep, "only": only}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("virtual base binds %v; want %v (the one-sided change, taken)", got, want)
	}
}

// REV-KEEP-BOTH-FALLTHROUGH-EDIT-HOLDS: a delete and an edit at one path
// under three-way-fallthrough and keep-both, the edit drawn to sort after
// the deletion marker, through two pairs of heads whose version order is
// opposite, merged from each end: the edit at the path, no `.keep-both-`
// path, no conflict entity.
func TestAm13_RevKeepBothFallthroughEditHolds(t *testing.T) {
	p := newRulePeer()
	marker := types.CanonicalDeletionMarkerHash()
	if _, err := p.hctx.Store.Put(types.CanonicalDeletionMarker()); err != nil {
		t.Fatal(err)
	}
	var edit hash.Hash
	for i := 0; ; i++ {
		edit = p.put(t, "test/file", map[string]any{"content": "edit", "n": i})
		if hashLess(marker, edit) {
			break
		}
	}
	b := p.version(t, map[string]hash.Hash{"doc": p.put(t, "test/file", map[string]any{"content": "base"})})

	type pair struct {
		ve, vd hash.Hash
		other  hash.Hash
	}
	var pairs []pair
	seen := map[bool]bool{}
	for i := 0; len(pairs) < 2 && i < 64; i++ {
		other := p.put(t, "test/file", map[string]any{"n": i})
		ve := p.version(t, map[string]hash.Hash{"doc": edit, "o": other}, b)
		vd := p.version(t, map[string]hash.Hash{"doc": marker, "o": other}, b)
		if k := hashLess(ve, vd); !seen[k] {
			seen[k] = true
			pairs = append(pairs, pair{ve, vd, other})
		}
	}
	if len(pairs) < 2 {
		t.Fatal("rig: no two pairs with opposite version orders")
	}
	params := types.RevisionMergeParamsData{Strategy: "keep-both", DeletionResolution: "three-way-fallthrough"}
	for i, pr := range pairs {
		for _, mineIsEdit := range []bool{true, false} {
			mine, theirs := pr.ve, pr.vd
			if !mineIsEdit {
				mine, theirs = pr.vd, pr.ve
			}
			resp, res := p.merge(t, mine, theirs, params)
			if resp.Status != 200 || res.Status != "merged" {
				t.Fatalf("pair %d (mine=edit %v): merge %d %q; want merged, no conflict", i, mineIsEdit, resp.Status, res.Status)
			}
			got := p.bindings(t, res.Version)
			want := map[string]hash.Hash{"doc": edit, "o": pr.other}
			if fmt.Sprint(got) != fmt.Sprint(want) {
				t.Fatalf("pair %d (version order %v, mine=edit %v): merged %v; want %v (the edit, nothing beside it)",
					i, hashLess(pr.ve, pr.vd), mineIsEdit, got, want)
			}
			if _, ok := p.hctx.LocationIndex.Get(conflictPath(testPH(p.hctx, "data/"), "doc")); ok {
				t.Fatalf("pair %d: a conflict is recorded at doc; keep-both keeps the edit and records none", i)
			}
		}
	}
}
