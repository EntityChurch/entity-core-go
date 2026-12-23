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

// REV-FALLTHROUGH-EDIT-HOLDS: a delete and an edit at one path under
// three-way-fallthrough, reached through two pairs of heads whose version
// order is opposite, merged from each side: the edit is bound in every
// result, and the conflict's local is the edit with no remote. The edit is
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
	b := p.version(t, map[string]hash.Hash{"doc": p.put(t, "test/file", map[string]any{"content": "base"})})

	type pair struct{ ve, vd hash.Hash }
	var pairs []pair
	seen := map[bool]bool{}
	for i := 0; len(pairs) < 2 && i < 64; i++ {
		other := p.put(t, "test/file", map[string]any{"n": i})
		ve := p.version(t, map[string]hash.Hash{"doc": edit, "o": other}, b)
		vd := p.version(t, map[string]hash.Hash{"doc": marker, "o": other}, b)
		if k := hashLess(ve, vd); !seen[k] {
			seen[k] = true
			pairs = append(pairs, pair{ve, vd})
		}
	}
	if len(pairs) < 2 {
		t.Fatal("rig: no two pairs with opposite version orders")
	}
	params := types.RevisionMergeParamsData{Strategy: "manual", DeletionResolution: "three-way-fallthrough"}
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
			if got := p.bindings(t, res.Version)["doc"]; got != edit {
				t.Fatalf("pair %d (version order %v, mine=edit %v): doc = %s; want the edit %s", i, hashLess(pr.ve, pr.vd), mineIsEdit, got, edit)
			}
			ch, ok := p.hctx.LocationIndex.Get(conflictPath(testPH(p.hctx, "data/"), "doc"))
			if !ok {
				t.Fatalf("pair %d: no conflict recorded", i)
			}
			ent, _ := p.hctx.Store.Get(ch)
			c, err := types.RevisionConflictDataFromEntity(ent)
			if err != nil {
				t.Fatal(err)
			}
			if c.Local != edit || !c.Remote.IsZero() {
				t.Fatalf("pair %d: conflict local %s remote %s; want local the edit, remote absent", i, c.Local, c.Remote)
			}
			if c.VersionLocal != pr.ve || c.VersionRemote != pr.vd {
				t.Fatalf("pair %d: version_local %s version_remote %s; want the edit's and the delete's", i, c.VersionLocal, c.VersionRemote)
			}
			if (c.CallerSide == types.ConflictSideLocal) != mineIsEdit {
				t.Fatalf("pair %d: caller_side %q; the caller's head holds the edit: %v", i, c.CallerSide, mineIsEdit)
			}
		}
	}
}
