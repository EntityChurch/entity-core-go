package validate

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/revision"
)

// Rows of per-file DRAFT 10 (§18.4): resolve ends displays only and admits
// only a member of the unit; a merge asked for with nothing coming in decides
// nothing; a pick is decided by its caller's strategy or writes nothing.

const pfDraft10 = "PROPOSAL-EACH-FILE-IS-DECIDED-BY-ITS-OWN-WRITES-A-SYNC-MERGE-DECIDES-NOTHING-AND-A-CONFLICT-TRAVELS-IN-THE-VERSION"

const (
	rowPfResolveEditedCopy = "rev_pf_resolve_edited_copy_stands"
	rowPfResolveUnitOnly   = "rev_pf_resolve_unit_only"
	rowPfAskedNothingIn    = "rev_pf_asked_nothing_coming_in"
	rowPfPickDecides       = "rev_pf_pick_decides_or_writes_nothing"
	rowPfPickOverOpen      = "rev_pf_pick_over_an_open_conflict"

	refPfResolveEditedCopy = "EXTENSION-REVISION 4.0 §11.2a (REV-RESOLVE-EDITED-COPY-STANDS; folded from " + pfDraft10 + " §18.1): under keep-both, a person edits the kept copy, then resolves doc to the entity it shows: doc keeps it, the record is unbound, the edited copy stays bound, and the next version binds the marker at .conflicts/doc. Red when resolve unbinds whatever is bound at the copy's name"
	refPfResolveUnitOnly   = "EXTENSION-REVISION 4.0 §11.2a (REV-RESOLVE-UNIT-ONLY; folded from " + pfDraft10 + " §18.1): resolve naming a held entity, readable and bound elsewhere in the prefix but neither at doc nor at a kept copy of its unit, answers 404 resolved_not_found; nothing is bound and the record stays bound"
	refPfAskedNothingIn    = "EXTENSION-REVISION 4.0 §11.2a (REV-ASKED-NOTHING-COMING-IN; folded from " + pfDraft10 + " §18.2): A holds doc open at D. A target-wins merge of D answers already_in_sync, and of an ancestor of D already_ahead; A's head does not move and doc stays open. Red when the asked merge is placed before the relationship (it answers merged)"
	refPfPickDecides       = "EXTENSION-REVISION 4.0 §11.2a (REV-PICK-DECIDES-OR-WRITES-NOTHING; folded from " + pfDraft10 + " §18.3): cherry-pick of a version that changed doc, where the local head has since written doc differently: with no strategy, 200 undecided naming doc, no version, head unmoved, no record under .conflicts/ and none in system/revision/{H}/conflicts/; source-wins binds the picked entity and binds no record; target-wins decides the only changed path, so it writes nothing and mints nothing (DRAFT 11 §19.5: the applied word, no version, head unmoved). The same for revert. Red when a pick records a conflict anywhere"
	refPfPickOverOpen      = "EXTENSION-REVISION 4.0 §11.2a (REV-PICK-OVER-AN-OPEN-CONFLICT; folded from " + pfDraft10 + " §18.3): cherry-pick of a change to doc where the local head holds doc open — the change made off the open version itself, so the open conflict alone needs the decision: with no strategy, undecided; source-wins writes the unit and the next reader sees no conflict at doc; target-wins writes nothing and leaves doc open (DRAFT 11 §19.5: no version, head unmoved)"
)

func runRevisionPerFileD10(ctx context.Context, client *PeerClient, r *CheckRunner) {
	r.Run(rowPfResolveEditedCopy, func() CheckOutcome {
		w := newPfWire(ctx, client, "pfeditedcopy")
		f, out, ok := w.forkWithRule("doc", "keep-both")
		if !ok {
			return out
		}
		if _, err := w.merge(f.writes[0], f.writes[1]); err != nil {
			return FailCheck("rig: the sync merge: " + err.Error())
		}
		shown, bound, err := treeBoundAt(ctx, client, w.prefix+"doc")
		if err != nil || !bound {
			return FailCheck(fmt.Sprintf("rig: doc after the merge: bound %v (%v)", bound, err))
		}
		copies, err := keptCopies(ctx, client, w.prefix)
		if err != nil || len(copies) != 1 {
			return FailCheck(fmt.Sprintf("rig: keep-both kept %d copies (%v), want 1", len(copies), err))
		}
		var copyName string
		for k := range copies {
			copyName = k
		}
		edited := pfEnt("the person's edit of the copy")
		if _, err := client.TreePut(ctx, w.prefix+copyName, edited); err != nil {
			return FailCheck("edit the kept copy: " + err.Error())
		}
		st, code, _, err := w.resolve("doc", &shown)
		if err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("resolve to the shown entity answered %d %q (%v), want 200", st, code, err))
		}
		if h, _, _ := treeBoundAt(ctx, client, w.prefix+"doc"); h != shown {
			return FailCheck("doc does not keep the shown entity")
		}
		if _, bound, _ := treeBoundAt(ctx, client, w.prefix+".conflicts/doc"); bound {
			return FailCheck("the record is still bound after resolve")
		}
		h, bound, err := treeBoundAt(ctx, client, w.prefix+copyName)
		if err != nil || !bound || h != edited.ContentHash {
			return FailCheck(fmt.Sprintf("the edited copy at %s: bound %v, %s (%v); want the person's edit %s still bound — resolve ends displays, never a write (§18.1)", copyName, bound, h, err, edited.ContentHash))
		}
		v, err := revCommit(ctx, client, w.prefix)
		if err != nil {
			return FailCheck("commit after resolve: " + err.Error())
		}
		ve, err := w.entry(v)
		if err != nil {
			return FailCheck("read the commit: " + err.Error())
		}
		if msg := w.wantMarker(ve.Root, ".conflicts/doc", "the commit after resolve"); msg != "" {
			return FailCheck(msg)
		}
		return PassCheck("resolve kept doc, unbound the record, left the edited copy bound; the next version binds the marker")
	})

	r.Run(rowPfResolveUnitOnly, func() CheckOutcome {
		w := newPfWire(ctx, client, "pfunitonly")
		f, out, ok := w.fork("doc", 2)
		if !ok {
			return out
		}
		if _, err := w.merge(f.writes[0], f.writes[1]); err != nil {
			return FailCheck("rig: the sync merge: " + err.Error())
		}
		stable, bound, err := treeBoundAt(ctx, client, w.prefix+"stable")
		if err != nil || !bound {
			return FailCheck(fmt.Sprintf("rig: stable: bound %v (%v)", bound, err))
		}
		shown, _, _ := treeBoundAt(ctx, client, w.prefix+"doc")
		rec, bound, _ := treeBoundAt(ctx, client, w.prefix+".conflicts/doc")
		if !bound {
			return FailCheck("rig: the merge left no record at .conflicts/doc")
		}
		st, code, _, err := w.resolve("doc", &stable)
		if err != nil || st != 404 || code != "resolved_not_found" {
			return FailCheck(fmt.Sprintf("resolve naming stable's entity — held and readable, bound in the prefix but not in doc's unit — answered %d %q (%v); want 404 resolved_not_found", st, code, err))
		}
		if h, _, _ := treeBoundAt(ctx, client, w.prefix+"doc"); h != shown {
			return FailCheck("the refused resolve moved doc")
		}
		if h, bound, _ := treeBoundAt(ctx, client, w.prefix+".conflicts/doc"); !bound || h != rec {
			return FailCheck("the refused resolve unbound or changed the record")
		}
		return PassCheck("an entity outside the unit is not admitted: 404 resolved_not_found, doc and the record unchanged")
	})

	r.Run(rowPfAskedNothingIn, func() CheckOutcome {
		w := newPfWire(ctx, client, "pfaskednothing")
		f, out, ok := w.fork("doc", 2)
		if !ok {
			return out
		}
		sync, err := w.merge(f.writes[0], f.writes[1])
		if err != nil {
			return FailCheck("rig: the sync merge: " + err.Error())
		}
		d := sync.Version
		for _, arm := range []struct {
			remote hash.Hash
			word   string
		}{{d, "already_in_sync"}, {f.writes[0], "already_ahead"}} {
			m, err := w.mergeWith(d, arm.remote, "target-wins")
			if err != nil {
				return FailCheck("merge with target-wins: " + err.Error())
			}
			if m.Status != arm.word || !m.Version.IsZero() {
				return FailCheck(fmt.Sprintf("a target-wins merge of %s at D answered %s version %s, want %s and no version: in sync or ahead nothing comes in, so a per-call value decides nothing (§18.2)", arm.remote, m.Status, m.Version, arm.word))
			}
			if h, err := revHead(ctx, client, w.prefix); err != nil || h != d {
				return FailCheck(fmt.Sprintf("head after %s is %s (%v), want D %s", arm.word, h, err, d))
			}
			if _, bound, _ := treeBoundAt(ctx, client, w.prefix+".conflicts/doc"); !bound {
				return FailCheck(fmt.Sprintf("doc is no longer open after %s", arm.word))
			}
		}
		return PassCheck("target-wins at D: already_in_sync of D, already_ahead of its ancestor; head unmoved, doc open")
	})

	r.Run(rowPfPickDecides, func() CheckOutcome {
		for _, op := range []string{"cherry-pick", "revert"} {
			for _, s := range []string{"", "source-wins", "target-wins"} {
				if msg := w10PickDecides(ctx, client, op, s); msg != "" {
					return FailCheck(fmt.Sprintf("%s, strategy %q: %s (%s)", op, s, msg, refPfPickDecides))
				}
			}
		}
		return PassCheck("cherry-pick and revert: undecided writes nothing; source-wins mints one version that binds no record; target-wins writes nothing and mints nothing")
	})

	r.Run(rowPfPickOverOpen, func() CheckOutcome {
		for _, s := range []string{"", "source-wins", "target-wins"} {
			if msg := w10PickOverOpen(ctx, client, s); msg != "" {
				return FailCheck(fmt.Sprintf("strategy %q: %s (%s)", s, msg, refPfPickOverOpen))
			}
		}
		return PassCheck("over an open conflict: undecided with none, source-wins closes it, target-wins writes nothing and leaves it open")
	})
}

// w10PickDecides drives one arm of REV-PICK-DECIDES-OR-WRITES-NOTHING on a
// fresh prefix: "" where it holds.
func w10PickDecides(ctx context.Context, client *PeerClient, op, strategy string) string {
	w := newPfWire(ctx, client, "pfpick-"+op+"-"+strings.TrimSuffix(strategy, "-wins"))
	base, err := w.commitAt(hash.Hash{}, map[string]entity.Entity{"doc": pfEnt("base"), "stable": pfEnt("stable")}, nil)
	if err != nil {
		return "rig: base: " + err.Error()
	}
	vc, vl := pfEnt("the picked change"), pfEnt("the local head's write")
	c, err := w.commitAt(base, map[string]entity.Entity{"doc": vc}, nil)
	if err != nil {
		return "rig: the change: " + err.Error()
	}
	localParent, applies := base, vc.ContentHash
	if op == "revert" {
		localParent, applies = c, pfEnt("base").ContentHash
	}
	local, err := w.commitAt(localParent, map[string]entity.Entity{"doc": vl}, nil)
	if err != nil {
		return "rig: the local head: " + err.Error()
	}
	a, msg := w.pick(op, c, strategy)
	if msg != "" {
		return msg
	}
	return w.pickHolds(a, local, strategy, applies, vl.ContentHash, false)
}

// w10PickOverOpen drives one arm of REV-PICK-OVER-AN-OPEN-CONFLICT.
func w10PickOverOpen(ctx context.Context, client *PeerClient, strategy string) string {
	w := newPfWire(ctx, client, "pfpickopen-"+strings.TrimSuffix(strategy, "-wins"))
	f, out, ok := w.fork("doc", 2)
	if !ok {
		return out.message
	}
	sync, err := w.merge(f.writes[0], f.writes[1])
	if err != nil {
		return "rig: the sync merge: " + err.Error()
	}
	d := sync.Version
	shown, _, _ := treeBoundAt(ctx, client, w.prefix+"doc")
	vc := pfEnt("a change off the open version")
	c, err := w.commitAt(d, map[string]entity.Entity{"doc": vc}, nil)
	if err != nil {
		return "rig: the change: " + err.Error()
	}
	if resp, err := checkoutKeeping(ctx, client, types.RevisionCheckoutParamsData{Prefix: w.prefix, Version: d}); err != nil || resp.Status != 200 {
		return fmt.Sprintf("rig: checkout D: %v %v", resp.Status, err)
	}
	a, msg := w.pick("cherry-pick", c, strategy)
	if msg != "" {
		return msg
	}
	return w.pickHolds(a, d, strategy, vc.ContentHash, shown, true)
}

type w10Pick struct {
	op        string
	status    uint
	code      string
	word      string
	version   hash.Hash
	conflicts []string
}

// w10Applied is the pick's applied word: cherry_picked or reverted.
func w10Applied(a w10Pick) string {
	if a.op == "revert" {
		return "reverted"
	}
	return "cherry_picked"
}

func (w *pfWire) pick(op string, v hash.Hash, strategy string) (w10Pick, string) {
	var p any = types.RevisionCherryPickParamsData{Prefix: w.prefix, Version: v, Strategy: strategy}
	if op == "revert" {
		p = types.RevisionRevertParamsData{Prefix: w.prefix, Version: v, Strategy: strategy}
	}
	resp, err := w.c.RevisionExecute(w.ctx, op, p)
	if err != nil {
		return w10Pick{}, op + ": " + err.Error()
	}
	if resp.Status != 200 {
		return w10Pick{status: resp.Status, code: revisionErrorCode(resp)}, fmt.Sprintf("%s answered %d %s", op, resp.Status, revisionErrorCode(resp))
	}
	if op == "revert" {
		var res types.RevisionRevertResultData
		if _, err := decodeRevisionResult(resp, &res); err != nil {
			return w10Pick{}, err.Error()
		}
		return w10Pick{op: op, status: 200, word: res.Status, version: res.Version, conflicts: res.Conflicts}, ""
	}
	var res types.RevisionCherryPickResultData
	if _, err := decodeRevisionResult(resp, &res); err != nil {
		return w10Pick{}, err.Error()
	}
	return w10Pick{op: op, status: 200, word: res.Status, version: res.Version, conflicts: res.Conflicts}, ""
}

// pickHolds judges a pick at local over doc: "" where it holds. applies is
// what source-wins binds, kept what target-wins leaves; open is whether doc
// was open at local.
func (w *pfWire) pickHolds(a w10Pick, local hash.Hash, strategy string, applies, kept hash.Hash, open bool) string {
	if n, err := w.storeConflicts(); err != nil || n != 0 {
		return fmt.Sprintf("system/revision/{H}/conflicts/ holds %d (%v): a pick records nothing in the retired store", n, err)
	}
	if strategy == "" {
		if a.word != "undecided" || !slices.Equal(a.conflicts, []string{"doc"}) || !a.version.IsZero() {
			return fmt.Sprintf("answered %s %v version %s, want undecided [doc] and no version", a.word, a.conflicts, a.version)
		}
		if h, err := revHead(w.ctx, w.c, w.prefix); err != nil || h != local {
			return fmt.Sprintf("undecided moved head to %s (%v)", h, err)
		}
		if h, _, _ := treeBoundAt(w.ctx, w.c, w.prefix+"doc"); h != kept {
			return "undecided wrote doc"
		}
		if _, bound, _ := treeBoundAt(w.ctx, w.c, w.prefix+".conflicts/doc"); bound != open {
			return fmt.Sprintf("undecided changed .conflicts/doc: bound %v, want %v", bound, open)
		}
		return ""
	}
	if strategy == "target-wins" {
		// DRAFT 11 §19.5 (py P-18d-1): target-wins decides the only changed
		// path, so the pick writes nothing: its applied word, no version,
		// head unmoved, doc as it was.
		if a.word != w10Applied(a) || !a.version.IsZero() || len(a.conflicts) != 0 {
			return fmt.Sprintf("answered %s %v version %s, want the applied word and no version: target-wins decided the only changed path, so the pick writes nothing (%s §19.5)", a.word, a.conflicts, a.version, pfDraft10)
		}
		if h, err := revHead(w.ctx, w.c, w.prefix); err != nil || h != local {
			return fmt.Sprintf("a pick that writes nothing moved head to %s (%v)", h, err)
		}
		if h, _, _ := treeBoundAt(w.ctx, w.c, w.prefix+"doc"); h != kept {
			return "target-wins wrote doc"
		}
		if _, bound, _ := treeBoundAt(w.ctx, w.c, w.prefix+".conflicts/doc"); bound != open {
			return fmt.Sprintf("target-wins changed .conflicts/doc: bound %v, want %v", bound, open)
		}
		return ""
	}
	if a.version.IsZero() || len(a.conflicts) != 0 || strings.Contains(a.word, "conflict") {
		return fmt.Sprintf("answered %s %v version %s, want one version and no conflicts", a.word, a.conflicts, a.version)
	}
	ve, err := w.entry(a.version)
	if err != nil {
		return "read the pick's version: " + err.Error()
	}
	if !slices.Equal(ve.Parents, []hash.Hash{local}) {
		return fmt.Sprintf("the pick's parents are %v, want the local head %s", ve.Parents, local)
	}
	if got, _, err := w.at(ve.Root, "doc"); err != nil || got != applies {
		return fmt.Sprintf("the version binds %s at doc, want %s", got, applies)
	}
	recH, recBound, err := w.at(ve.Root, ".conflicts/doc")
	if err != nil {
		return "read .conflicts/doc: " + err.Error()
	}
	switch {
	case open:
		if msg := w.wantMarker(ve.Root, ".conflicts/doc", "source-wins over an open conflict"); msg != "" {
			return msg + ": writing the unit closes it, and the next reader must see no conflict"
		}
		if _, bound, _ := treeBoundAt(w.ctx, w.c, w.prefix+".conflicts/doc"); bound {
			return "source-wins left the record in the live tree"
		}
	default:
		if recBound && !pfIsMarker(recH) {
			return "the pick's version binds a record at .conflicts/doc"
		}
		if _, bound, _ := treeBoundAt(w.ctx, w.c, w.prefix+".conflicts/doc"); bound {
			return "the pick bound a record in the live tree"
		}
	}
	return ""
}

// storeConflicts counts what the retired peer-local store holds for the
// prefix. An unbound listing is none; any other failure is an error.
func (w *pfWire) storeConflicts() (int, error) {
	abs := "/" + string(w.c.RemotePeerID()) + "/" + w.prefix
	listing, _, err := w.c.TreeListing(w.ctx, "system/revision/"+revision.PrefixHash(abs)+"/conflicts/")
	if err != nil {
		if strings.Contains(err.Error(), "status 404") {
			return 0, nil
		}
		return 0, err
	}
	return len(listing), nil
}

func (w *pfWire) resolve(path string, resolved *hash.Hash) (uint, string, types.RevisionResolveResultData, error) {
	var res types.RevisionResolveResultData
	resp, err := w.c.RevisionExecute(w.ctx, "resolve", types.RevisionResolveParamsData{Prefix: w.prefix, Path: path, Resolved: resolved})
	if err != nil {
		return 0, "", res, err
	}
	if resp.Status != 200 {
		return resp.Status, revisionErrorCode(resp), res, nil
	}
	_, err = decodeRevisionResult(resp, &res)
	return 200, "", res, err
}

// forkWithRule is fork with a .merge-rule in the base deciding every path by
// strategy.
func (w *pfWire) forkWithRule(path, strategy string) (pfFork, CheckOutcome, bool) {
	var f pfFork
	rule := mustCreateEntity(types.TypeRevisionMergeRule, map[string]any{"rules": []any{map[string]string{"pattern": "*", "strategy": strategy}}})
	var err error
	f.base, err = w.commitAt(hash.Hash{}, map[string]entity.Entity{path: pfEnt("base"), "stable": pfEnt("stable"), ".merge-rule": rule}, nil)
	if err != nil {
		return f, FailCheck("rig: base: " + err.Error()), false
	}
	for i := range 2 {
		e := pfEnt(fmt.Sprintf("%s-w%d", path, i))
		v, err := w.commitAt(f.base, map[string]entity.Entity{path: e}, nil)
		if err != nil {
			return f, FailCheck(fmt.Sprintf("rig: write %d: %s", i, err)), false
		}
		f.writes = append(f.writes, v)
		f.ents = append(f.ents, e.ContentHash)
	}
	return f, CheckOutcome{}, true
}
