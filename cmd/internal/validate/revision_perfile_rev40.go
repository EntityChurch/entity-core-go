package validate

import (
	"context"
	"fmt"
	"strings"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Rows the EXTENSION-REVISION 4.0 fold decided past the proposal's
// amendments (arch -19-h).

const (
	rowPfMergeRuleDefault = "rev_pf_merge_rule_takes_the_default"
	refPfMergeRuleDefault = "EXTENSION-REVISION 4.0 §2.3a (\"A conflict at .merge-rule itself leaves no rule record: the default rule decides until it is resolved\"), §3.6 step 2 (\"first .merge-rule, under the default rule, then every other path under the rule that state gives\") (arch -19-h A-19h-3): under a rule whose own entry for .merge-rule is manual, two writes each changing a different field of the rule record go in to one field-merged record and no record at .conflicts/.merge-rule; two writes changing one field two ways, one deleting doc and the other editing it, go in with .merge-rule open, its record bound at .conflicts/.merge-rule in the version and the live tree, and doc decided by the default rule (the edit, no record). Arm 3 (4.1 §2.3a, every reader; arch -19-l A-19l-2, rust's model row step 3): .merge-rule open between two keep-both rules whose keep_both_fields name no field in conflict at q, and an asked merge whose per-call deletion_resolution cannot reach q (an edit against an edit): q stays open, where either side's rule would have decided it. Red when .merge-rule is re-decided under the rule it gave, its record skipped, or the shown entity read as the rule"
)

func declareRevisionPerFileRev40(r *CheckRunner) {
	r.Declare(rowPfMergeRuleDefault, refPfMergeRuleDefault)
}

func runRevisionPerFileRev40(ctx context.Context, client *PeerClient, r *CheckRunner) {
	r.Run(rowPfMergeRuleDefault, func() CheckOutcome {
		// Each arm runs on its own prefix and each failure is named, so a
		// kernel red at one arm is still measured at the other.
		var failed []string
		for _, arm := range []struct {
			name string
			run  func(context.Context, *PeerClient) string
		}{
			{"two fields changed apart", r40RuleFieldsMerge},
			{"one field changed two ways", r40RuleOpen},
			{"an asked merge under an open .merge-rule", r40RuleOpenAsked},
		} {
			if msg := arm.run(ctx, client); msg != "" {
				failed = append(failed, arm.name+": "+msg)
			}
		}
		if len(failed) > 0 {
			return FailCheck(fmt.Sprintf("%d of 3 arms: %s (%s)", len(failed), strings.Join(failed, "; "), refPfMergeRuleDefault))
		}
		return PassCheck(".merge-rule takes the default rule's state: two fields changed apart merge into one record; one field changed two ways is open with a record at .conflicts/.merge-rule, and the default rule decides doc; an asked merge under it reads no rule either, and q stays open")
	})
}

func r40Rule(fields map[string]any) entity.Entity {
	return mustCreateEntity(types.TypeRevisionMergeRule, fields)
}

var r40Manual = []any{map[string]any{"pattern": "*", "strategy": "manual"}}

// r40RuleFieldsMerge: the default three-way merges the two fields; the
// rule's own manual entry, read for .merge-rule, would leave it open.
func r40RuleFieldsMerge(ctx context.Context, client *PeerClient) string {
	w := newPfWire(ctx, client, "pfruledefmerge")
	base, err := w.commitAt(hash.Hash{}, map[string]entity.Entity{
		"doc": pfEnt("base"), ".merge-rule": r40Rule(map[string]any{"rules": r40Manual})}, nil)
	if err != nil {
		return "rig: base: " + err.Error()
	}
	a, err := w.commitAt(base, map[string]entity.Entity{".merge-rule": r40Rule(map[string]any{
		"rules": r40Manual, "keep_both_order": "modified_at"})}, nil)
	if err != nil {
		return "rig: a: " + err.Error()
	}
	b, err := w.commitAt(base, map[string]entity.Entity{".merge-rule": r40Rule(map[string]any{
		"rules": r40Manual, "keep_both_fields": []any{"content"}})}, nil)
	if err != nil {
		return "rig: b: " + err.Error()
	}
	want := r40Rule(map[string]any{"rules": r40Manual, "keep_both_order": "modified_at", "keep_both_fields": []any{"content"}}).ContentHash
	m, err := w.merge(a, b)
	if err != nil {
		return "the merge: " + err.Error()
	}
	if m.Version.IsZero() {
		return fmt.Sprintf("the merge answered %s with no version", m.Status)
	}
	me, err := w.entry(m.Version)
	if err != nil {
		return "read the merge: " + err.Error()
	}
	if h, bound, _ := w.at(me.Root, ".conflicts/.merge-rule"); bound && !pfIsMarker(h) {
		return "two fields of the rule record changed apart: the version binds a record at .conflicts/.merge-rule; .merge-rule is decided under the default rule, which merges them, never under the manual entry it gives"
	}
	if got, _, _ := w.at(me.Root, ".merge-rule"); got != want {
		return fmt.Sprintf("the version binds %s at .merge-rule, want the field-merged record %s", got, want)
	}
	return ""
}

// r40RuleOpen: one field changed two ways is open under the default, so it
// is displayed with a record, and no rule decides doc.
func r40RuleOpen(ctx context.Context, client *PeerClient) string {
	w := newPfWire(ctx, client, "pfruledefopen")
	base, err := w.commitAt(hash.Hash{}, map[string]entity.Entity{
		"doc": pfEnt("base"), ".merge-rule": r40Rule(map[string]any{"rules": r40Manual})}, nil)
	if err != nil {
		return "rig: base: " + err.Error()
	}
	ra := r40Rule(map[string]any{"rules": []any{map[string]any{"pattern": "*", "strategy": "manual", "deletion_resolution": "deletion-wins"}}})
	rb := r40Rule(map[string]any{"rules": []any{map[string]any{"pattern": "*", "strategy": "manual", "deletion_resolution": "three-way-fallthrough"}}})
	a, err := w.commitAt(base, map[string]entity.Entity{".merge-rule": ra}, []string{"doc"})
	if err != nil {
		return "rig: a: " + err.Error()
	}
	edit := pfEnt("an edit at doc")
	b, err := w.commitAt(base, map[string]entity.Entity{".merge-rule": rb, "doc": edit}, nil)
	if err != nil {
		return "rig: b: " + err.Error()
	}
	m, err := w.merge(a, b)
	if err != nil {
		return "the merge: " + err.Error()
	}
	if m.Version.IsZero() {
		return fmt.Sprintf("the merge answered %s with no version", m.Status)
	}
	me, err := w.entry(m.Version)
	if err != nil {
		return "read the merge: " + err.Error()
	}
	rec, bound, err := w.at(me.Root, ".conflicts/.merge-rule")
	if err != nil || !bound || pfIsMarker(rec) {
		return fmt.Sprintf("the rule record changed two ways: the version binds %s at .conflicts/.merge-rule (bound %v, %v), want a record: a conflict travels in the version, .merge-rule's too (§2.2, §3.6)", rec, bound, err)
	}
	if live, lb, err := treeBoundAt(ctx, client, w.prefix+".conflicts/.merge-rule"); err != nil || !lb || live != rec {
		return fmt.Sprintf("the live tree binds %s at .conflicts/.merge-rule (bound %v, %v), want the version's record %s", live, lb, err, rec)
	}
	if got, _, _ := w.at(me.Root, "doc"); got != edit.ContentHash {
		return fmt.Sprintf("doc binds %s, want the edit %s: with .merge-rule open no rule record is read, and the default preserve-on-conflict keeps the edit", got, edit.ContentHash)
	}
	if h, b, _ := w.at(me.Root, ".conflicts/doc"); b && !pfIsMarker(h) {
		return "doc has a record: a side's rule decided it, where .merge-rule is open and the default decides"
	}
	return ""
}

// r40RuleOpenAsked: .merge-rule is open between two keep-both rules, each of
// which would decide q (a conflict only on a field its keep_both_fields does
// not name: one entity, §5.1). An asked merge whose per-call value cannot
// reach q reads the state's rule as every reader does (4.1 §2.3a): none, so
// the default leaves q open.
func r40RuleOpenAsked(ctx context.Context, client *PeerClient) string {
	w := newPfWire(ctx, client, "pfruledefasked")
	kb := func(order string) entity.Entity {
		return r40Rule(map[string]any{
			"rules":            []any{map[string]any{"pattern": "*", "strategy": "keep-both"}},
			"keep_both_fields": []any{"other"},
			"keep_both_order":  order,
		})
	}
	qv := func(content string) entity.Entity {
		return mustCreateEntity("test/revision-pf-rule-asked", map[string]string{"content": content, "other": "0", "nonce": w.prefix})
	}
	base, err := w.commitAt(hash.Hash{}, map[string]entity.Entity{"q": qv("0"), ".merge-rule": kb("modified_at")}, nil)
	if err != nil {
		return "rig: base: " + err.Error()
	}
	a, err := w.commitAt(base, map[string]entity.Entity{"q": qv("A"), ".merge-rule": kb("created_at")}, nil)
	if err != nil {
		return "rig: a: " + err.Error()
	}
	b, err := w.commitAt(base, map[string]entity.Entity{"q": qv("B"), ".merge-rule": kb("updated_at")}, nil)
	if err != nil {
		return "rig: b: " + err.Error()
	}
	m, err := w.mergeParams(a, types.RevisionMergeParamsData{Prefix: w.prefix, RemoteVersion: b, DeletionResolution: "deletion-wins"})
	if err != nil {
		return "the asked merge: " + err.Error()
	}
	if m.Version.IsZero() {
		return fmt.Sprintf("the asked merge answered %s with no version", m.Status)
	}
	me, err := w.entry(m.Version)
	if err != nil {
		return "read the merge: " + err.Error()
	}
	if rec, bound, _ := w.at(me.Root, ".conflicts/.merge-rule"); !bound || pfIsMarker(rec) {
		return "rig: .merge-rule is not open in the version (keep_both_order changed two ways)"
	}
	if rec, bound, _ := w.at(me.Root, ".conflicts/q"); !bound || pfIsMarker(rec) {
		return "q has no record: the asked merge read the open .merge-rule's shown entity as the rule (either side's keep-both decides q); with .merge-rule open no rule record is read by any reader, and the per-call deletion_resolution does not reach an edit against an edit (4.1 §2.3a, §5.1)"
	}
	return ""
}
