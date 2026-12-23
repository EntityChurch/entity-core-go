package revision

// FOLLOWING Am. 12 §23.3: an open delete against an edit binds the edit.
// Red under its mutation:
//
//	go test -tags mut_versionrank -run 'TestAm12_RevFallthroughEditHolds' ./ext/revision/
//
// §23.2's three rows are in am12_innerresult_rows_test.go, built only under
// mut_innerresult: §23.2 is measured red in the mesh and not built (go -16-d).

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// REV-FALLTHROUGH-EDIT-HOLDS (4.0, restated: the rule from the state, and a
// record, as rust builds it): a delete and an edit at one path under
// three-way-fallthrough, reached through two pairs of heads whose version
// order is opposite, merged from each side: the edit is bound in every
// result, and one record shows it and names both writes, the delete with no
// entity. The edit is
// drawn to sort after the deletion marker, so ranking the marker as an
// entity by content hash binds the marker.
func TestAm12_RevFallthroughEditHolds(t *testing.T) {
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
	rule := p.put(t, types.TypeRevisionMergeRule, ruleRecordData([]ruleSpec{{Pattern: "*", Strategy: "manual", DeletionResolution: "three-way-fallthrough"}}, nil))
	b := p.version(t, map[string]hash.Hash{"doc": p.put(t, "test/file", map[string]any{"content": "base"}), mergeRulePath: rule})

	type pair struct{ ve, vd hash.Hash }
	var pairs []pair
	seen := map[bool]bool{}
	for i := 0; len(pairs) < 2 && i < 64; i++ {
		other := p.put(t, "test/file", map[string]any{"n": i})
		ve := p.version(t, map[string]hash.Hash{"doc": edit, "o": other, mergeRulePath: rule}, b)
		vd := p.version(t, map[string]hash.Hash{"doc": marker, "o": other, mergeRulePath: rule}, b)
		if k := hashLess(ve, vd); !seen[k] {
			seen[k] = true
			pairs = append(pairs, pair{ve, vd})
		}
	}
	if len(pairs) < 2 {
		t.Fatal("rig: no two pairs with opposite version orders")
	}
	var params types.RevisionMergeParamsData
	for i, pr := range pairs {
		for _, mineIsEdit := range []bool{true, false} {
			mine, theirs := pr.ve, pr.vd
			if !mineIsEdit {
				mine, theirs = pr.vd, pr.ve
			}
			resp, res := p.merge(t, mine, theirs, params)
			if resp.Status != 200 {
				t.Fatalf("pair %d: merge %d", i, resp.Status)
			}
			got := p.bindings(t, res.Version)
			if got["doc"] != edit {
				t.Fatalf("pair %d (version order %v, mine=edit %v): doc = %s; want the edit %s", i, hashLess(pr.ve, pr.vd), mineIsEdit, got["doc"], edit)
			}
			ent, ok := p.hctx.Store.Get(got[conflictsDir+"doc"])
			c, isRec := FrontierConflictFromEntity(ent)
			if !ok || !isRec {
				t.Fatalf("pair %d: no record at %sdoc in the version", i, conflictsDir)
			}
			names := map[hash.Hash]hash.Hash{}
			for _, m := range c.Frontier {
				names[m.Version] = m.Entity
			}
			if c.Shown != edit || len(c.Frontier) != 2 || names[pr.ve] != edit || !names[pr.vd].IsZero() {
				t.Fatalf("pair %d: record shows %s, frontier %+v; want the edit shown, the edit's version naming it and the delete's naming no entity", i, c.Shown, c.Frontier)
			}
		}
	}
}
