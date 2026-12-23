package revision

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// REVISION Am. 8 (PROPOSAL-FOLLOWING-IS-FETCH-GOING-IN-IS-MERGE-AND-TWO-PEERS-
// MERGING-ONE-PAIR-OF-HEADS-MAKE-ONE-VERSION §18): the rows R18-3 and R18-5
// add, as go built them before the ruling.

// REV-DELETE-VS-EDIT-DEFAULT (R18-3): with no per-call value, no record and
// no config, a delete against an edit is decided by preserve-on-conflict:
// the edit is bound and no conflict is written. The same with a rule record
// in the base whose entries match nothing else, and with the sides swapped.
// Mutation: send a marker-against-edit path to the default three-way
// (resolveLeafConflict without the marker test) → a conflict; red.
func TestRevDeleteVsEditDefault(t *testing.T) {
	for _, arm := range []struct {
		name         string
		record       bool
		localDeletes bool
	}{
		{"no record, local deletes", false, true},
		{"no record, remote deletes", false, false},
		{"a record matching nothing else", true, true},
	} {
		p := newRulePeer()
		mustPutMarker(t, p.hctx.Store)
		doc := func(v string) hash.Hash { return p.put(t, "test/doc", map[string]string{"x": v}) }
		bb := map[string]hash.Hash{"f": doc("base")}
		if arm.record {
			bb[mergeRulePath] = p.put(t, types.TypeRevisionMergeRule, ruleRecordData([]ruleSpec{{Pattern: "nothing-here", Strategy: "source-wins"}}, nil))
		}
		side := func(f hash.Hash) map[string]hash.Hash {
			m := map[string]hash.Hash{"f": f}
			if r, ok := bb[mergeRulePath]; ok {
				m[mergeRulePath] = r
			}
			return m
		}
		base := p.version(t, bb)
		edit := doc("edit")
		deleted := p.version(t, side(types.CanonicalDeletionMarkerHash()), base)
		edited := p.version(t, side(edit), base)
		mine, theirs := deleted, edited
		if !arm.localDeletes {
			mine, theirs = edited, deleted
		}
		// The live tree holds the local head, as on a peer whose head it is.
		for k, v := range p.bindings(t, mine) {
			if !types.IsDeletionMarker(v) {
				if err := p.hctx.LocationIndex.Set("data/"+k, v); err != nil {
					t.Fatal(err)
				}
			}
		}
		resp, res := p.merge(t, mine, theirs, types.RevisionMergeParamsData{})
		if resp.Status != 200 || res.Status != "merged" || len(res.Conflicts) != 0 {
			t.Errorf("%s: %d status=%q conflicts=%v; want 200 merged, none", arm.name, resp.Status, res.Status, res.Conflicts)
			continue
		}
		if got := p.bindings(t, res.Version)["f"]; got != edit {
			t.Errorf("%s: f = %s in the merged version, want the edit", arm.name, got)
		}
		if got, _ := p.hctx.LocationIndex.Get("data/f"); got != edit {
			t.Errorf("%s: the live f = %s, want the edit", arm.name, got)
		}
	}
}

// REV-REVERT-REBINDS-DELETED (R18-5): commit p, delete p, commit, revert the
// deletion: p is bound again. conditional_bind compares live values, and a
// deletion marker's live value is unbound. Mutation: liveHolds reads a
// marker as a bound value → the revert skips p as "a live write"; red.
func TestRevRevertRebindsDeleted(t *testing.T) {
	h := NewHandler()
	hctx := newTestContext()
	mustPutMarker(t, hctx.Store)
	commit := func() hash.Hash {
		t.Helper()
		resp, err := h.Handle(context.Background(), makeRequest(t, hctx, "commit", types.RevisionCommitParamsData{Prefix: "data/"}))
		if err != nil || resp.Status != 200 {
			t.Fatalf("commit: %v %v", resp, err)
		}
		r, _ := types.RevisionCommitResultDataFromEntity(resp.Result)
		return r.Version
	}
	storeEntity(t, hctx, "data/keep", "test/document", map[string]string{"content": "k"})
	p := storeEntity(t, hctx, "data/p", "test/document", map[string]string{"content": "p"})
	commit()
	if _, _, err := hctx.LocationIndex.Remove("data/p"); err != nil {
		t.Fatal(err)
	}
	deletion := commit()

	resp, err := h.Handle(context.Background(), makeRequest(t, hctx, "revert", types.RevisionRevertParamsData{Prefix: "data/", Version: deletion}))
	if err != nil {
		t.Fatal(err)
	}
	res, _ := types.RevisionRevertResultDataFromEntity(resp.Result)
	if resp.Status != 200 || res.Status != "reverted" {
		t.Fatalf("revert the deletion: %d %q, want 200 reverted", resp.Status, res.Status)
	}
	if got, ok := hctx.LocationIndex.Get("data/p"); !ok || got != p {
		t.Fatalf("p after reverting its deletion: bound=%v %s, want %s", ok, got, p)
	}
}
