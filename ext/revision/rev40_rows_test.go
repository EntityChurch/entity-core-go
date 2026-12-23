package revision

// EXTENSION-REVISION 4.0 rows that the fold added past the proposal's
// amendments (arch -19-h). Each names the mutation it is red under
// (mutations.go).

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// ruleRec is a rule record with the given fields.
func (r *pfRig) ruleRec(fields map[string]any) hash.Hash {
	r.t.Helper()
	raw, err := ecf.Encode(fields)
	if err != nil {
		r.t.Fatal(err)
	}
	e, err := entity.NewEntity(types.TypeRevisionMergeRule, cbor.RawMessage(raw))
	if err != nil {
		r.t.Fatal(err)
	}
	h, err := r.cs.Put(e)
	if err != nil {
		r.t.Fatal(err)
	}
	return h
}

// .merge-rule takes the default rule's decision, and is recorded when open
// (4.0 §2.3a, §3.6 step 2; arch -19-h A-19h-3). Red under mut_ruleredecided
// (go and rust before it: .merge-rule re-decided under the rule it gave, its
// record skipped).
//
// Arm 1: two peers each change a different field of a rule whose own entry
// for .merge-rule is manual. The default three-way merges them into one
// record. Re-decided under the rule it gave, manual leaves it open.
//
// Arm 2: the two change one field differently. The default leaves it open:
// .conflicts/.merge-rule is bound, the root carries no rule, and the default
// rule decides every other path (an edit against a delete: the edit, no
// record). Each side's rule would decide doc otherwise.
func TestRev40_MergeRuleTakesTheDefaultRulesState(t *testing.T) {
	manual := []any{map[string]any{"pattern": "*", "strategy": "manual"}}

	t.Run("fields merge into one record", func(t *testing.T) {
		r := newPfRig(t)
		base := r.commit(hash.Hash{}, map[string]hash.Hash{
			"doc": r.ent(map[string]any{"v": 0}), mergeRulePath: r.ruleRec(map[string]any{"rules": manual})})
		a := r.commit(base, map[string]hash.Hash{mergeRulePath: r.ruleRec(map[string]any{
			"rules": manual, "keep_both_order": "modified_at"})})
		b := r.commit(base, map[string]hash.Hash{mergeRulePath: r.ruleRec(map[string]any{
			"rules": manual, "keep_both_fields": []any{"content"}})})
		want := r.ruleRec(map[string]any{
			"rules": manual, "keep_both_order": "modified_at", "keep_both_fields": []any{"content"}})
		for _, v := range []hash.Hash{r.goIn(a, b), r.goIn(b, a)} {
			if rec := r.record(v, mergeRulePath); rec != nil {
				t.Fatalf("two fields of the rule changed apart: a record at .conflicts/.merge-rule (re-decided under the rule it gave)")
			}
			if got := r.at(v, mergeRulePath); got != want {
				t.Fatalf(".merge-rule = %s, want the field-merged record %s", got, want)
			}
		}
	})

	t.Run("one field changed two ways is open, and the default decides", func(t *testing.T) {
		r := newPfRig(t)
		e0, e1 := r.ent(map[string]any{"v": 0}), r.ent(map[string]any{"v": 1})
		base := r.commit(hash.Hash{}, map[string]hash.Hash{"doc": e0, mergeRulePath: r.ruleRec(map[string]any{"rules": manual})})
		ra := r.ruleRec(map[string]any{"rules": []any{map[string]any{
			"pattern": "*", "strategy": "manual", "deletion_resolution": "deletion-wins"}}})
		rb := r.ruleRec(map[string]any{"rules": []any{map[string]any{
			"pattern": "*", "strategy": "manual", "deletion_resolution": "three-way-fallthrough"}}})
		a := r.commit(base, map[string]hash.Hash{mergeRulePath: ra, "doc": hash.Hash{}})
		b := r.commit(base, map[string]hash.Hash{mergeRulePath: rb, "doc": e1})
		x, y := r.goIn(a, b), r.goIn(b, a)
		if x != y {
			t.Fatalf("one set of writes, two versions: %s, %s", x, y)
		}
		r.recordNames(x, mergeRulePath, ra, rb)
		e, _ := loadVersionFromStore(r.cs, x)
		if rule := newPfWalk(r.cs, nil).ruleIn(e.Root); rule != nil {
			t.Fatal("a root holding .merge-rule open carries a rule record; §2.3a: none until it is resolved")
		}
		if got := r.at(x, "doc"); got != e1 {
			t.Fatalf("doc = %s, want the edit %s (the default preserve-on-conflict)", got, e1)
		}
		if r.record(x, "doc") != nil {
			t.Fatal("doc has a record: a side's rule decided it, not the default")
		}
	})
}
