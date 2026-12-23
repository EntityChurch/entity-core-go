package validate

import (
	"context"
	"fmt"
	"slices"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// The wire rows of per-file Am. 14 (PROPOSAL-EACH-FILE-IS-DECIDED-BY-ITS-OWN-
// WRITES-A-SYNC-MERGE-DECIDES-NOTHING-AND-A-CONFLICT-TRAVELS-IN-THE-VERSION
// §23.5, a DRAFT on the merged proposal; it folds as EXTENSION-REVISION 4.2).
// REV-SHALLOW-DESCENT-UNKNOWN is in process only (§23.5: no wire DAG reaches
// the test ahead of §3.4's relationship and a merge version's base state).

const (
	pfAm14 = "PROPOSAL-EACH-FILE-IS-DECIDED-BY-ITS-OWN-WRITES-A-SYNC-MERGE-DECIDES-NOTHING-AND-A-CONFLICT-TRAVELS-IN-THE-VERSION Am. 14 (DRAFT)"

	rowRevShallowBaseAtBoundary  = "rev_shallow_base_at_a_boundary_is_no_answer"
	revShallowBaseAtBoundaryDecl = "EXTENSION-REVISION 4.1 §3.5 (At a shallow boundary, as replaced by " + pfAm14 + " §23.2), §5.2, §8.6, its row REV-SHALLOW-BASE-AT-A-BOUNDARY (§23.5): heads a, b over X, X's parent not held, each changing a different field of p (maps of one type) → merge answers 409 shallow_history naming X, in two DAGs a peer holding the history tells apart: X wrote p (deep: resolved), and X binds what a sync merge below it field-merged from two writes, with no record (deep: open, a base of two members). After pull deepens, each gives the deep answer: merged, and merged_with_conflicts naming p. Red when the boundary's binding is read as the base"

	rowPfOwnWhichConfig = "rev_pf_own_resolution_which_config"
	refPfOwnWhichConfig = "EXTENSION-REVISION 4.1 §5.1 (Which configuration, and A missing handler stops nothing as " + pfAm14 + " §23.7 adds to it: \"A handler the peer does not serve is not a handler that returns none: the cascade ends at its entry, and no later entry is tried for that path\"), its row REV-OWN-RESOLUTION-WHICH-CONFIG (§23.5), §23.7's wire arm: a peer whose per-type entry for p's type names a handler it does not serve, with per-path entries wc/* manual and wc/doc three-way; two writes changing different fields of wc/doc go in, and the peer writes nothing on top of the derived version: wc/doc stays open with the sync merge's record, naming both writes. Red when an unserved handler is read as one that returns none (the wc/doc entry's field merge is written). The arms that need a handler to resolve or return none are in process: the validator serves no handler"
)

func declareRevAm14Rows(r *CheckRunner) {
	r.Declare(rowRevShallowBaseAtBoundary, revShallowBaseAtBoundaryDecl)
}

func declareRevisionPerFileAm14(r *CheckRunner) {
	r.Declare(rowPfOwnWhichConfig, refPfOwnWhichConfig)
}

// derived authors a derived version binding files over parents. Its root
// must be the one a peer computes from them (§9.2): a peer that holds the
// parents checks it.
func (d *scriptedDAG) derived(files map[string]entity.Entity, parents ...hash.Hash) (hash.Hash, error) {
	v, err := d.version(files, parents...)
	if err != nil {
		return hash.Hash{}, err
	}
	e := d.entries[v]
	delete(d.entries, v)
	delete(d.parents, v)
	ve, err := types.RevisionEntryDataFromEntity(e)
	if err != nil {
		return hash.Hash{}, err
	}
	ve.Derived = true
	de, err := ve.ToEntity()
	if err != nil {
		return hash.Hash{}, err
	}
	d.entries[de.ContentHash] = de
	d.parents[de.ContentHash] = ve.Parents
	return de.ContentHash, nil
}

// REV-SHALLOW-BASE-AT-A-BOUNDARY. A peer that holds X and not its parent
// cannot tell the two DAGs apart: in the first the per-path base is X's
// write, in the second two writes a sync merge field-merged below X. A field
// merge over X's binding read as the base resolves both, and a peer holding
// the history leaves the second open.
func revShallowBaseAtBoundary(ctx context.Context, client *PeerClient) CheckOutcome {
	var notes []string
	for _, dag := range []string{"X wrote p", "X binds a sync merge of two writes"} {
		d := newScriptedDAG()
		sr := d.remote(nil)
		out := remoteSession(client, sr, func(remote string) CheckOutcome {
			doc := func(x, y, z int) entity.Entity {
				return mustCreateEntity("test/revision-am14-doc", map[string]any{"x": x, "y": y, "z": z, "nonce": d.nonce})
			}
			other := func(n string) entity.Entity { return d.leaf("am14-" + n) }
			fail := func(err error) CheckOutcome { return FailCheck(dag + ": fixture: " + err.Error()) }
			r, err := d.version(map[string]entity.Entity{"p": doc(0, 0, 0)})
			if err != nil {
				return fail(err)
			}
			var below, x hash.Hash
			deepOpen := false
			if dag == "X wrote p" {
				if below, err = d.version(map[string]entity.Entity{"p": doc(0, 0, 0), "q": other("below")}, r); err != nil {
					return fail(err)
				}
				if x, err = d.version(map[string]entity.Entity{"p": doc(1, 1, 0), "q": other("below")}, below); err != nil {
					return fail(err)
				}
			} else {
				deepOpen = true
				w1, err := d.version(map[string]entity.Entity{"p": doc(1, 0, 0)}, r)
				if err != nil {
					return fail(err)
				}
				w2, err := d.version(map[string]entity.Entity{"p": doc(0, 1, 0)}, r)
				if err != nil {
					return fail(err)
				}
				// The sync merge of w1 and w2: p field-merged, no record.
				if below, err = d.derived(map[string]entity.Entity{"p": doc(1, 1, 0)}, w1, w2); err != nil {
					return fail(err)
				}
				if x, err = d.version(map[string]entity.Entity{"p": doc(1, 1, 0), "q": other("X")}, below); err != nil {
					return fail(err)
				}
			}
			q := other("X")
			if !deepOpen {
				q = other("below") // X wrote p alone; q is below's
			}
			a, err := d.version(map[string]entity.Entity{"p": doc(1, 1, 7), "q": q}, x)
			if err != nil {
				return fail(err)
			}
			b, err := d.version(map[string]entity.Entity{"p": doc(9, 1, 0), "q": q}, x)
			if err != nil {
				return fail(err)
			}
			d.withheld[below] = true
			pfx, err := heldPair(ctx, client, d, sr, "shbase", remote, a, b)
			if err != nil {
				return revFixtureOutcome("REV-SHALLOW-BASE-AT-A-BOUNDARY "+dag, err)
			}
			mresp, err := revCall(ctx, client, "merge", types.RevisionMergeParamsData{Prefix: pfx, RemoteVersion: b})
			if err != nil {
				return FailCheck("merge: " + err.Error())
			}
			if ed := revErrorData(mresp); mresp.Status != 409 || ed.Code != "shallow_history" || ed.Version != x {
				mr, _ := revMergeResult(mresp)
				return FailCheck(fmt.Sprintf("REV-SHALLOW-BASE-AT-A-BOUNDARY FAIL (%s): merge of b at head a, each changing a different field of p over X (%s) whose parent is not held, answered %d %q version=%s (status %q, conflicts %v); want 409 shallow_history naming X: below X the per-path base is one write or several, and a field merge over X's binding read as the base resolves p where a base of two leaves it open (§23.2)", dag, x, mresp.Status, ed.Code, ed.Version, mr.Status, mr.Conflicts))
			}
			delete(d.withheld, below)
			d.refresh(sr)
			presp, err := revCall(ctx, client, "pull", types.RevisionPullParamsData{Prefix: pfx, Remote: remote})
			if err != nil {
				return FailCheck("pull: " + err.Error())
			}
			mr, err := revMergeResult(presp)
			if err != nil || mr.Version.IsZero() {
				ed := revErrorData(presp)
				return FailCheck(fmt.Sprintf("REV-SHALLOW-BASE-AT-A-BOUNDARY FAIL (%s): with the history served, pull answered %v %q version=%s; want 200 and the merge a peer holding the history makes", dag, err, ed.Code, ed.Version))
			}
			if open := slices.Contains(mr.Conflicts, "p"); open != deepOpen || (deepOpen && mr.Status != "merged_with_conflicts") || (!deepOpen && mr.Status != "merged") {
				return FailCheck(fmt.Sprintf("REV-SHALLOW-BASE-AT-A-BOUNDARY FAIL (%s): after the deepen the merge answered %q naming %v; want p open %v (the per-path base is %s)", dag, mr.Status, mr.Conflicts, deepOpen, map[bool]string{true: "two writes below X", false: "X's write"}[deepOpen]))
			}
			notes = append(notes, fmt.Sprintf("%s: 409 naming X, then %s", dag, mr.Status))
			return PassCheck("")
		})
		if out.Severity() != Pass {
			return out
		}
	}
	return PassCheck(fmt.Sprintf("a field merge over a base at a boundary is no answer: %v", notes))
}

// rev_pf_own_resolution_which_config: the per-type entry's handler is not
// served, so the cascade ends there and the path stays open; the most
// specific per-path entry is never tried (§5.1 as §23.7 adds to it).
func revPfOwnWhichConfig(ctx context.Context, client *PeerClient) CheckOutcome {
	const typeName = "test/revision-am14-which-config-doc"
	const path = "wc/doc"
	w := newPfWire(ctx, client, "pfwhich")
	scrub := func() {
		_, _ = revCall(ctx, client, "merge-config", types.RevisionMergeConfigParamsData{Scope: "type", Name: typeName, Action: "delete"})
	}
	scrub()
	defer scrub()
	resp, err := revCall(ctx, client, "merge-config", types.RevisionMergeConfigParamsData{Scope: "type", Name: typeName, Action: "set",
		Config: &types.RevisionMergeConfigData{Pattern: "*", Strategy: "handler", Handler: "app/merge/rev-am14-unserved"}})
	if err != nil || resp.Status != 200 {
		return FailCheck(fmt.Sprintf("rig: configure the per-type entry: %d %v", resp.Status, err))
	}
	delSub, err := setPathConfig(ctx, client, "pfwhich-subtree", types.RevisionMergeConfigData{Pattern: "wc/*", Strategy: "manual"})
	defer delSub()
	if err != nil {
		return FailCheck("rig: configure wc/*: " + err.Error())
	}
	delExact, err := setPathConfig(ctx, client, "pfwhich-exact", types.RevisionMergeConfigData{Pattern: path, Strategy: "three-way"})
	defer delExact()
	if err != nil {
		return FailCheck("rig: configure wc/doc: " + err.Error())
	}
	doc := func(x, y int) entity.Entity {
		return mustCreateEntity(typeName, map[string]any{"x": x, "y": y})
	}
	rule := mustCreateEntity(types.TypeRevisionMergeRule, map[string]any{"rules": []any{map[string]string{"pattern": "*", "strategy": "manual"}}})
	base, err := w.commitAt(hash.Hash{}, map[string]entity.Entity{path: doc(0, 0), ".merge-rule": rule}, nil)
	if err != nil {
		return FailCheck("rig: base: " + err.Error())
	}
	a, err := w.commitAt(base, map[string]entity.Entity{path: doc(1, 0)}, nil)
	if err != nil {
		return FailCheck("rig: write a: " + err.Error())
	}
	b, err := w.commitAt(base, map[string]entity.Entity{path: doc(0, 1)}, nil)
	if err != nil {
		return FailCheck("rig: write b: " + err.Error())
	}
	m, err := w.merge(a, b)
	if err != nil {
		return FailCheck("the sync merge: " + err.Error())
	}
	if m.Version.IsZero() {
		return FailCheck(fmt.Sprintf("the sync merge answered %s with no version", m.Status))
	}
	ve, err := w.entry(m.Version)
	if err != nil {
		return FailCheck("read the merge's version: " + err.Error())
	}
	if got, _, err := w.at(ve.Root, path); err == nil && got == doc(1, 1).ContentHash {
		return FailCheck(fmt.Sprintf("the peer wrote the wc/doc entry's field merge at wc/doc: an unserved handler was read as one that returns none, and the next entry was tried. A handler the peer does not serve ends the cascade, and the path stays open (%s)", refPfOwnWhichConfig))
	}
	if !ve.Derived || len(ve.Parents) != 2 {
		return FailCheck(fmt.Sprintf("the head is derived %v with %d parents, want the sync merge's derived version over a and b: a handler the peer does not serve ends the cascade, so the peer writes nothing on top (§23.7)", ve.Derived, len(ve.Parents)))
	}
	rec, out, ok := w.mustRecord(ve.Root, path)
	if !ok {
		return out
	}
	if msg := rec.names([]hash.Hash{a, b}, []hash.Hash{doc(1, 0).ContentHash, doc(0, 1).ContentHash}); msg != "" {
		return FailCheck("wc/doc's record is not the sync merge's: " + msg)
	}
	if m.Status != "merged_with_conflicts" || !slices.Contains(m.Conflicts, path) {
		return FailCheck(fmt.Sprintf("the merge answered %s naming %v, want merged_with_conflicts naming %s (§16.1)", m.Status, m.Conflicts, path))
	}
	return PassCheck("a per-type entry whose handler the peer does not serve ends the cascade: wc/doc stays open with the sync merge's record, and neither wc/doc's three-way nor wc/*'s manual is tried")
}
