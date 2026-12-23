package validate

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Rows of 4.2 §4.4.4's pseudocode at a call that carries per-call values
// (workbench G-21d-1): the word is fast_forward wherever the local head is
// behind and the merge lands on the remote, and a call whose values decide
// nothing is never handed to the peer's own configuration.

const (
	rowPfBehindASyncMergeFastForwards = "rev_pf_behind_a_sync_merge_is_a_fast_forward"
	refPfBehindASyncMergeFastForwards = "EXTENSION-REVISION 4.2 §4.4.4 (\"if relationship == \\\"behind\\\" and target == remote: return {status: \\\"fast_forward\\\", version: remote}\"), §5.1 (a merge a person asks for: \"a call that decides nothing fast-forwards\") (workbench G-21d-1): a and b write different paths from one base and go in by a sync merge M; from a, a merge of M answers fast_forward naming M, with no per-call value, with strategy three-way and with strategy keep-both, and the dry run of each answers fast_forward without moving the head. M's cover is its two writing versions, so the cover's size is not the test. Red when a strictly-behind call carrying a per-call value answers merged"

	rowPfAskedNeverOwnResolution = "rev_pf_asked_merge_never_falls_to_own_resolution"
	refPfAskedNeverOwnResolution = "EXTENSION-REVISION 4.2 §4.4.4 (\"if asked is not empty: target = asked_decisions(…) elif len(N) > 1: target = own_resolution(ctx, sync) or target\"), §5.1 (\"Nothing decided, no version: the answer is the sync merge's\") (workbench G-21d-1): under a rule record of manual, a and b change two different fields of aw/doc; the peer's own per-path entry for aw/doc is three-way, which would resolve it by fields. A merge of b from a carrying strategy manual decides nothing and answers merged_with_conflicts naming aw/doc, the version derived and the record bound at .conflicts/aw/doc. Control: the same merge with no per-call value answers merged, the peer's own write on top. Red when a call whose values decide nothing is resolved by the peer's own configuration"
)

func declareRevisionPerFileAskedWord(r *CheckRunner) {
	r.Declare(rowPfBehindASyncMergeFastForwards, refPfBehindASyncMergeFastForwards)
	r.Declare(rowPfAskedNeverOwnResolution, refPfAskedNeverOwnResolution)
}

func runRevisionPerFileAskedWord(ctx context.Context, client *PeerClient, r *CheckRunner) {
	r.Run(rowPfBehindASyncMergeFastForwards, func() CheckOutcome {
		if msg := awBehindASyncMerge(ctx, client); msg != "" {
			return FailCheck(fmt.Sprintf("%s (%s)", msg, refPfBehindASyncMergeFastForwards))
		}
		return PassCheck("behind a sync merge, every call answers fast_forward naming the remote, with or without a per-call value, dry or written")
	})
	r.Run(rowPfAskedNeverOwnResolution, func() CheckOutcome {
		if msg := awAskedNeverOwn(ctx, client); msg != "" {
			return FailCheck(fmt.Sprintf("%s (%s)", msg, refPfAskedNeverOwnResolution))
		}
		return PassCheck("a call carrying manual answers the sync merge's state, aw/doc open; with no per-call value the peer's own three-way writes on top")
	})
}

func awBehindASyncMerge(ctx context.Context, client *PeerClient) string {
	w := newPfWire(ctx, client, "pfbehindff")
	base, err := w.commitAt(hash.Hash{}, map[string]entity.Entity{"stable": pfEnt("stable")}, nil)
	if err != nil {
		return "rig: base: " + err.Error()
	}
	a, err := w.commitAt(base, map[string]entity.Entity{"a.txt": pfEnt("a")}, nil)
	if err != nil {
		return "rig: write a: " + err.Error()
	}
	b, err := w.commitAt(base, map[string]entity.Entity{"b.txt": pfEnt("b")}, nil)
	if err != nil {
		return "rig: write b: " + err.Error()
	}
	m, err := w.merge(b, a)
	if err != nil {
		return "rig: the sync merge: " + err.Error()
	}
	if m.Status != "merged" || m.Version.IsZero() {
		return fmt.Sprintf("rig: the sync merge of a and b answered %s %s, want merged with a version", m.Status, m.Version)
	}
	var failed []string
	for _, strategy := range []string{"", "three-way", "keep-both"} {
		for _, dry := range []bool{true, false} {
			p := types.RevisionMergeParamsData{Prefix: w.prefix, RemoteVersion: m.Version, Strategy: strategy}
			if dry {
				p.DryRun = &dry
			}
			got, err := w.mergeParams(a, p)
			if err != nil {
				failed = append(failed, fmt.Sprintf("strategy %q dry %v: %v", strategy, dry, err))
				continue
			}
			if got.Status != "fast_forward" || got.Version != m.Version {
				failed = append(failed, fmt.Sprintf("strategy %q dry %v: %s naming %s, want fast_forward naming %s", strategy, dry, got.Status, got.Version, m.Version))
			}
		}
	}
	return strings.Join(failed, "; ")
}

func awAskedNeverOwn(ctx context.Context, client *PeerClient) string {
	const path = "aw/doc"
	const cfgName = "pfaskedown"
	del, err := setPathConfig(ctx, client, cfgName, types.RevisionMergeConfigData{Pattern: path, Strategy: "three-way"})
	defer del()
	if err != nil {
		return "rig: configure aw/doc: " + err.Error()
	}
	doc := func(x, y int) entity.Entity {
		return mustCreateEntity("test/revision-perfile-doc", map[string]any{"x": x, "y": y})
	}
	rule := mustCreateEntity(types.TypeRevisionMergeRule, map[string]any{"rules": r40Manual})
	var failed []string
	for _, strategy := range []string{"", "manual"} {
		w := newPfWire(ctx, client, "pfaskedown"+strategy)
		base, err := w.commitAt(hash.Hash{}, map[string]entity.Entity{path: doc(0, 0), ".merge-rule": rule}, nil)
		if err != nil {
			return "rig: base: " + err.Error()
		}
		a, err := w.commitAt(base, map[string]entity.Entity{path: doc(1, 0)}, nil)
		if err != nil {
			return "rig: write a: " + err.Error()
		}
		b, err := w.commitAt(base, map[string]entity.Entity{path: doc(0, 1)}, nil)
		if err != nil {
			return "rig: write b: " + err.Error()
		}
		got, err := w.mergeWith(a, b, strategy)
		if err != nil {
			failed = append(failed, fmt.Sprintf("strategy %q: %v", strategy, err))
			continue
		}
		ve, err := w.entry(got.Version)
		if err != nil {
			failed = append(failed, fmt.Sprintf("strategy %q: read the version: %v", strategy, err))
			continue
		}
		rec, open, err := w.at(ve.Root, ".conflicts/"+path)
		if err != nil {
			failed = append(failed, fmt.Sprintf("strategy %q: read .conflicts/%s: %v", strategy, path, err))
			continue
		}
		open = open && !pfIsMarker(rec)
		if strategy == "" {
			if got.Status != "merged" || open || ve.Derived {
				failed = append(failed, fmt.Sprintf("control, no per-call value: %s naming %v, open %v, derived %v; want merged, the peer's own write on top", got.Status, got.Conflicts, open, ve.Derived))
			}
			continue
		}
		if got.Status != "merged_with_conflicts" || !slices.Contains(got.Conflicts, path) || !open || !ve.Derived {
			failed = append(failed, fmt.Sprintf("strategy %q decides nothing: %s naming %v, open %v, derived %v; want merged_with_conflicts naming %s in the sync merge's derived version", strategy, got.Status, got.Conflicts, open, ve.Derived, path))
		}
	}
	return strings.Join(failed, "; ")
}
