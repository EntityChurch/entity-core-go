package validate

import (
	"context"
	"fmt"
	"slices"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Rows of per-file DRAFT 11 (§19.7, and §19.4 which 19.7 does not row): a
// path needs a decision by what the head binds; a pick never drops a
// person's write; what a pick closes it ends; a pick that writes nothing
// mints nothing; undecided names only what its caller may read.

const (
	rowPfPickJudgedByValue    = "rev_pf_pick_judged_by_value"
	rowPfPickAppliesEdited    = "rev_pf_pick_applies_an_edited_copy"
	rowPfPickEndsWhatItCloses = "rev_pf_pick_ends_what_it_closes"
	rowPfPickWritesNothing    = "rev_pf_pick_writes_nothing"
	rowPfUndecidedReadable    = "rev_pf_undecided_names_what_the_caller_reads"
	rowPfOwnEntryResolves     = "rev_pf_own_entry_resolves"

	refPfPickJudgedByValue    = "EXTENSION-REVISION 4.0 §11.2a (REV-PICK-JUDGED-BY-VALUE; folded from " + pfDraft10 + " §19.1): the local head wrote doc and then wrote back the ancestor's entity; a cherry-pick of a change to doc with no strategy answers cherry_picked and doc binds the picked entity. Red under a history walk (undecided)"
	refPfPickAppliesEdited    = "EXTENSION-REVISION 4.0 §11.2a (REV-PICK-APPLIES-AN-EDITED-COPY; folded from " + pfDraft10 + " §19.2): a picked version changed a path named like a kept copy that binds no frontier entity of any unit; the pick applies it like any file. Red under a name-shaped skip"
	refPfPickEndsWhatItCloses = "EXTENSION-REVISION 4.0 §11.2a (REV-PICK-ENDS-WHAT-IT-CLOSES; folded from " + pfDraft10 + " §19.3): under keep-both the head holds doc open with a kept copy; a source-wins pick of a change to doc binds the picked entity, and the record and the unedited copy are unbound in the version and the live tree. Red when the copies are left bound"
	refPfPickWritesNothing    = "EXTENSION-REVISION 4.0 §11.2a (REV-PICK-WRITES-NOTHING; folded from " + pfDraft10 + " §19.5): a pick that writes no path mints no version and leaves the head where it is, answering its applied word with no version, by both roads — target-wins on the only changed path that needs a decision, and a head that already binds what the pick would. cherry-pick and revert. Red when a version is minted"
	refPfOwnEntryResolves     = "EXTENSION-REVISION 4.0 §5.1, §4.4.4 (a peer's own resolution, over the wire; no §11.2a row; folded from " + pfDraft10 + " §9.3, §10.2, §11.5): the base's rule record says manual on pfown-doc; the peer's own per-path config says three-way. Two writes changing different fields go in by a sync merge: the head is a write whose one parent is the derived version, pfown-doc binds the field merge, and no record is open. With the peer configured manual at that exact path (the control), the same merge leaves pfown-doc open. Under three-way-fallthrough, an edit against a delete at pfown-gone, with the peer's config naming a handler and deletion_resolution deletion-wins, is decided by deletion-wins: unbound, no record. Red when a peer's own resolution runs a handler only"
	refPfUndecidedReadable    = "EXTENSION-REVISION 4.0 §4.4.15 (no row of its own in 19.7; no §11.2a row; folded from " + pfDraft10 + " §19.4): a caller holding get on the prefix and on pub/* only picks a change to pub/a and x that both need a decision: undecided, conflicts [pub/a]; a change to x alone: undecided with no conflicts. Red when undecided names a path the caller may not read"
)

func declareRevisionPerFileD11(r *CheckRunner) {
	r.Declare(rowPfPickJudgedByValue, refPfPickJudgedByValue)
	r.Declare(rowPfPickAppliesEdited, refPfPickAppliesEdited)
	r.Declare(rowPfPickEndsWhatItCloses, refPfPickEndsWhatItCloses)
	r.Declare(rowPfPickWritesNothing, refPfPickWritesNothing)
	r.Declare(rowPfUndecidedReadable, refPfUndecidedReadable)
	r.Declare(rowPfOwnEntryResolves, refPfOwnEntryResolves)
}

func runRevisionPerFileD11(ctx context.Context, client *PeerClient, r *CheckRunner) {
	r.Run(rowPfPickJudgedByValue, func() CheckOutcome {
		w := newPfWire(ctx, client, "pfbyvalue")
		vb := pfEnt("base")
		base, err := w.commitAt(hash.Hash{}, map[string]entity.Entity{"doc": vb, "stable": pfEnt("stable")}, nil)
		if err != nil {
			return FailCheck("rig: base: " + err.Error())
		}
		vc := pfEnt("the picked change")
		c, err := w.commitAt(base, map[string]entity.Entity{"doc": vc}, nil)
		if err != nil {
			return FailCheck("rig: the change: " + err.Error())
		}
		away, err := w.commitAt(base, map[string]entity.Entity{"doc": pfEnt("written, then written back")}, nil)
		if err != nil {
			return FailCheck("rig: the head's write: " + err.Error())
		}
		local, err := w.commitAt(away, map[string]entity.Entity{"doc": vb}, nil)
		if err != nil {
			return FailCheck("rig: the head's write back: " + err.Error())
		}
		a, msg := w.pick("cherry-pick", c, "")
		if msg != "" {
			return FailCheck(msg)
		}
		if a.word != "cherry_picked" || a.version.IsZero() || len(a.conflicts) != 0 {
			return FailCheck(fmt.Sprintf("answered %s %v version %s, want cherry_picked with a version: the head binds at doc what the change was made from, so applying it loses nothing (%s)", a.word, a.conflicts, a.version, refPfPickJudgedByValue))
		}
		ve, err := w.entry(a.version)
		if err != nil {
			return FailCheck("read the pick's version: " + err.Error())
		}
		if !slices.Equal(ve.Parents, []hash.Hash{local}) {
			return FailCheck(fmt.Sprintf("the pick's parents are %v, want the local head %s", ve.Parents, local))
		}
		if got, _, _ := w.at(ve.Root, "doc"); got != vc.ContentHash {
			return FailCheck(fmt.Sprintf("the version binds %s at doc, want the picked entity %s", got, vc.ContentHash))
		}
		return PassCheck("a head that wrote doc and wrote back the ancestor's entity needs no decision: cherry_picked, doc binds the picked entity")
	})

	r.Run(rowPfPickAppliesEdited, func() CheckOutcome {
		w := newPfWire(ctx, client, "pfcopyshape")
		// Shaped as keep-both names a copy of doc ({path}.keep-both-{hex8}),
		// and never a copy: no unit is open anywhere in this history.
		const shaped = "doc.keep-both-0badc0de"
		base, err := w.commitAt(hash.Hash{}, map[string]entity.Entity{"doc": pfEnt("base"), shaped: pfEnt("a file with a copy's name")}, nil)
		if err != nil {
			return FailCheck("rig: base: " + err.Error())
		}
		edit := pfEnt("a change to the copy-shaped file")
		c, err := w.commitAt(base, map[string]entity.Entity{shaped: edit}, nil)
		if err != nil {
			return FailCheck("rig: the change: " + err.Error())
		}
		if _, err := w.commitAt(base, map[string]entity.Entity{"other": pfEnt("the head's own write")}, nil); err != nil {
			return FailCheck("rig: the local head: " + err.Error())
		}
		a, msg := w.pick("cherry-pick", c, "")
		if msg != "" {
			return FailCheck(msg)
		}
		if a.word != "cherry_picked" || a.version.IsZero() {
			return FailCheck(fmt.Sprintf("answered %s %v version %s, want cherry_picked with a version: %s binds no frontier entity of any unit, so it is a file (%s)", a.word, a.conflicts, a.version, shaped, refPfPickAppliesEdited))
		}
		ve, err := w.entry(a.version)
		if err != nil {
			return FailCheck("read the pick's version: " + err.Error())
		}
		if got, _, _ := w.at(ve.Root, shaped); got != edit.ContentHash {
			return FailCheck(fmt.Sprintf("the version binds %s at %s, want the picked change %s: the pick dropped a person's write (%s)", got, shaped, edit.ContentHash, refPfPickAppliesEdited))
		}
		return PassCheck("a file shaped like a kept copy that is no unit's is applied like any file")
	})

	r.Run(rowPfPickEndsWhatItCloses, func() CheckOutcome {
		if msg := w11PickEnds(ctx, client); msg != "" {
			return FailCheck(fmt.Sprintf("%s (%s)", msg, refPfPickEndsWhatItCloses))
		}
		return PassCheck("source-wins over a keep-both unit binds the picked entity and ends the record and the unedited copy")
	})

	r.Run(rowPfPickWritesNothing, func() CheckOutcome {
		for _, op := range []string{"cherry-pick", "revert"} {
			if msg := w10PickDecides(ctx, client, op, "target-wins"); msg != "" {
				return FailCheck(fmt.Sprintf("%s, target-wins on the only changed path: %s (%s)", op, msg, refPfPickWritesNothing))
			}
			if msg := w11PickAlreadyBound(ctx, client, op); msg != "" {
				return FailCheck(fmt.Sprintf("%s, a head that already binds the change: %s (%s)", op, msg, refPfPickWritesNothing))
			}
		}
		return PassCheck("cherry-pick and revert that write nothing mint nothing, by both roads: the applied word, no version, head unmoved")
	})

	r.Run(rowPfUndecidedReadable, func() CheckOutcome {
		w := newPfWire(ctx, client, "pfundecidedread")
		base, err := w.commitAt(hash.Hash{}, map[string]entity.Entity{"pub/a": pfEnt("a base"), "x": pfEnt("x base")}, nil)
		if err != nil {
			return FailCheck("rig: base: " + err.Error())
		}
		both, err := w.commitAt(base, map[string]entity.Entity{"pub/a": pfEnt("a picked"), "x": pfEnt("x picked")}, nil)
		if err != nil {
			return FailCheck("rig: the change to both: " + err.Error())
		}
		xOnly, err := w.commitAt(base, map[string]entity.Entity{"x": pfEnt("x picked alone")}, nil)
		if err != nil {
			return FailCheck("rig: the change to x: " + err.Error())
		}
		local, err := w.commitAt(base, map[string]entity.Entity{"pub/a": pfEnt("a local"), "x": pfEnt("x local")}, nil)
		if err != nil {
			return FailCheck("rig: the local head: " + err.Error())
		}
		for _, arm := range []struct {
			name string
			v    hash.Hash
			want []string
		}{{"a change to pub/a and x", both, []string{"pub/a"}}, {"a change to x alone", xOnly, nil}} {
			a, msg := w.pickAsPubReader(arm.v)
			if msg != "" {
				return FailCheck(arm.name + ": " + msg)
			}
			if a.word != "undecided" || !slices.Equal(a.conflicts, arm.want) || !a.version.IsZero() {
				return FailCheck(fmt.Sprintf("%s: answered %s %v version %s, want undecided naming %v and no version (%s)", arm.name, a.word, a.conflicts, a.version, arm.want, refPfUndecidedReadable))
			}
			if h, err := revHead(ctx, client, w.prefix); err != nil || h != local {
				return FailCheck(fmt.Sprintf("%s: undecided moved head to %s (%v)", arm.name, h, err))
			}
		}
		return PassCheck("undecided names only what the caller may read: [pub/a] of two, and no conflicts where none is readable")
	})

	r.Run(rowPfOwnEntryResolves, func() CheckOutcome {
		// A type no other row configures, so no per-type config (§5.1 step
		// 1, which outranks every path config) decides here.
		doc := func(x, y int) entity.Entity {
			return mustCreateEntity("test/revision-perfile-own-doc", map[string]int{"x": x, "y": y})
		}
		manual := map[string]string{"pattern": "*", "strategy": "manual"}
		a, b := doc(1, 0), doc(0, 1)
		// A path config is the peer's, across every prefix: a name of this
		// run's own, so no config another run left matches it.
		id := newD2Run().id
		docPath, gonePath := "pfown-doc-"+id, "pfown-gone-"+id

		// Control: the peer configured manual at this exact path, which
		// outranks any wider path config another row left, and decides
		// nothing.
		ctl := types.RevisionMergeConfigData{Pattern: docPath, Strategy: "manual"}
		w, v, msg := w11OwnEntry(ctx, client, "pfown-ctl-"+id, docPath, manual, &ctl, doc(0, 0), a, &b)
		if msg != "" {
			return FailCheck("control: " + msg)
		}
		if ve, err := w.entry(v); err != nil || !ve.Derived {
			return FailCheck(fmt.Sprintf("control: with the peer configured manual at %s the sync merge's head is not the derived version (%v): manual decides nothing, so this row cannot attribute a resolution to the config", docPath, err))
		}
		if _, bound, _ := treeBoundAt(ctx, client, w.prefix+".conflicts/"+docPath); !bound {
			return FailCheck("control: manual left " + docPath + " closed")
		}

		cfg := types.RevisionMergeConfigData{Pattern: docPath, Strategy: "three-way"}
		w, v, msg = w11OwnEntry(ctx, client, "pfown-3w-"+id, docPath, manual, &cfg, doc(0, 0), a, &b)
		if msg != "" {
			return FailCheck("three-way: " + msg)
		}
		if msg := w.w11OwnWrite(v, docPath); msg != "" {
			return FailCheck(fmt.Sprintf("a peer configured three-way over a manual record: %s (%s)", msg, refPfOwnEntryResolves))
		}
		ve, _ := w.entry(v)
		if got, _, _ := w.at(ve.Root, docPath); got != doc(1, 1).ContentHash {
			return FailCheck(fmt.Sprintf("a peer configured three-way bound %s at pfown-doc, want the field merge %s", got, doc(1, 1).ContentHash))
		}

		gone := types.RevisionMergeConfigData{Pattern: gonePath, Strategy: "handler", Handler: "app/merge/pfown-unserved", DeletionResolution: "deletion-wins"}
		fallthrough3 := map[string]string{"pattern": "*", "strategy": "three-way", "deletion_resolution": "three-way-fallthrough"}
		w, v, msg = w11OwnEntry(ctx, client, "pfown-del-"+id, gonePath, fallthrough3, &gone, doc(0, 0), a, nil)
		if msg != "" {
			return FailCheck("delete: " + msg)
		}
		if msg := w.w11OwnWrite(v, gonePath); msg != "" {
			return FailCheck(fmt.Sprintf("an edit against a delete, the peer configured deletion-wins: %s; a delete in the frontier is the peer's own deletion_resolution's, never its handler's (§11.5) (%s)", msg, refPfOwnEntryResolves))
		}
		ve, _ = w.entry(v)
		if got, _, _ := w.at(ve.Root, gonePath); !got.IsZero() && !pfIsMarker(got) {
			return FailCheck(fmt.Sprintf("deletion-wins left %s bound at pfown-gone", got))
		}
		return PassCheck("a peer's own three-way resolves what a manual record left open, as a write on the derived version; with no config it stays open; a delete goes to the peer's deletion_resolution, never its handler")
	})
}

// w11OwnEntry drives one arm of rev_pf_own_entry_resolves on a fresh prefix:
// the sync merge of two writes to path under rule, at a peer configured as
// cfg (none: no config). It answers the merge's version and "" or a message.
func w11OwnEntry(ctx context.Context, client *PeerClient, suffix, path string, rule map[string]string, cfg *types.RevisionMergeConfigData, base, a entity.Entity, b *entity.Entity) (*pfWire, hash.Hash, string) {
	w := newPfWire(ctx, client, suffix)
	if cfg != nil {
		del, err := setPathConfig(ctx, client, suffix, *cfg)
		defer del()
		if err != nil {
			return w, hash.Hash{}, "rig: configure the peer: " + err.Error()
		}
	}
	rec := mustCreateEntity(types.TypeRevisionMergeRule, map[string]any{"rules": []any{rule}})
	bv, err := w.commitAt(hash.Hash{}, map[string]entity.Entity{path: base, ".merge-rule": rec}, nil)
	if err != nil {
		return w, hash.Hash{}, "rig: base: " + err.Error()
	}
	av, err := w.commitAt(bv, map[string]entity.Entity{path: a}, nil)
	if err != nil {
		return w, hash.Hash{}, "rig: write a: " + err.Error()
	}
	var set map[string]entity.Entity
	var del []string
	if b != nil {
		set = map[string]entity.Entity{path: *b}
	} else {
		del = []string{path}
	}
	other, err := w.commitAt(bv, set, del)
	if err != nil {
		return w, hash.Hash{}, "rig: write b: " + err.Error()
	}
	m, err := w.merge(av, other)
	if err != nil {
		return w, hash.Hash{}, "the sync merge: " + err.Error()
	}
	if m.Version.IsZero() {
		return w, hash.Hash{}, fmt.Sprintf("the sync merge answered %s with no version", m.Status)
	}
	return w, m.Version, ""
}

// w11OwnWrite judges that v is a peer's own resolution: a write, its one
// parent the derived version, with no record open at path.
func (w *pfWire) w11OwnWrite(v hash.Hash, path string) string {
	ve, err := w.entry(v)
	if err != nil {
		return "read the merge's version: " + err.Error()
	}
	if ve.Derived || len(ve.Parents) != 1 {
		return fmt.Sprintf("the head is derived %v with %d parents, want a write on top of the derived version: the peer's own configuration resolved nothing (§9.3)", ve.Derived, len(ve.Parents))
	}
	if pe, err := w.entry(ve.Parents[0]); err != nil || !pe.Derived {
		return fmt.Sprintf("the resolution's parent is not the derived version (%v)", err)
	}
	if h, bound, err := w.at(ve.Root, ".conflicts/"+path); err != nil || (bound && !pfIsMarker(h)) {
		return fmt.Sprintf("the resolution still records %s open (%v)", path, err)
	}
	return ""
}

// w11PickEnds drives REV-PICK-ENDS-WHAT-IT-CLOSES: "" where it holds. §19.3's
// "an edited copy is a write and stands" has no committed form: a version
// that writes a kept copy writes the unit (§2.1, §15.2), so no head holds an
// edited copy beside an open unit.
func w11PickEnds(ctx context.Context, client *PeerClient) string {
	w := newPfWire(ctx, client, "pfpickends")
	f, out, ok := w.forkWithRule("doc", "keep-both")
	if !ok {
		return out.message
	}
	sync, err := w.merge(f.writes[0], f.writes[1])
	if err != nil {
		return "rig: the sync merge: " + err.Error()
	}
	d := sync.Version
	if _, bound, _ := treeBoundAt(ctx, client, w.prefix+".conflicts/doc"); !bound {
		return "rig: keep-both left doc closed, so this row proves nothing about a unit's copies"
	}
	copies, err := keptCopies(ctx, client, w.prefix)
	if err != nil || len(copies) != 1 {
		return fmt.Sprintf("rig: keep-both kept %d copies (%v), want 1", len(copies), err)
	}
	var copyName string
	for k := range copies {
		copyName = k
	}
	vc := pfEnt("a change off the open version")
	c, err := w.commitAt(d, map[string]entity.Entity{"doc": vc}, nil)
	if err != nil {
		return "rig: the change: " + err.Error()
	}
	local := d
	if resp, err := checkoutKeeping(ctx, client, types.RevisionCheckoutParamsData{Prefix: w.prefix, Version: d}); err != nil || resp.Status != 200 {
		return fmt.Sprintf("rig: checkout D: %v %v", resp.Status, err)
	}
	a, msg := w.pick("cherry-pick", c, "source-wins")
	if msg != "" {
		return msg
	}
	if a.word != "cherry_picked" || a.version.IsZero() {
		return fmt.Sprintf("answered %s %v version %s, want cherry_picked with a version", a.word, a.conflicts, a.version)
	}
	ve, err := w.entry(a.version)
	if err != nil {
		return "read the pick's version: " + err.Error()
	}
	if !slices.Equal(ve.Parents, []hash.Hash{local}) {
		return fmt.Sprintf("the pick's parents are %v, want the local head %s", ve.Parents, local)
	}
	if got, _, _ := w.at(ve.Root, "doc"); got != vc.ContentHash {
		return fmt.Sprintf("the version binds %s at doc, want the picked entity", got)
	}
	if msg := w.wantMarker(ve.Root, ".conflicts/doc", "source-wins over a keep-both unit"); msg != "" {
		return msg
	}
	if _, bound, _ := treeBoundAt(ctx, client, w.prefix+".conflicts/doc"); bound {
		return "source-wins left the record in the live tree"
	}
	got, bound, err := w.at(ve.Root, copyName)
	if err != nil {
		return "read the copy in the version: " + err.Error()
	}
	if bound && !pfIsMarker(got) {
		return fmt.Sprintf("the version still binds the unedited kept copy %s: the pick closed its unit, so the copy ends with it", copyName)
	}
	if _, live, _ := treeBoundAt(ctx, client, w.prefix+copyName); live {
		return fmt.Sprintf("the live tree still holds the unedited kept copy %s", copyName)
	}
	return ""
}

// w11PickAlreadyBound drives §19.5's second road: the head already binds at
// doc what the pick would, so no path is written. "" where it holds.
func w11PickAlreadyBound(ctx context.Context, client *PeerClient, op string) string {
	w := newPfWire(ctx, client, "pfpickbound-"+op)
	vb, vc := pfEnt("base"), pfEnt("the change")
	base, err := w.commitAt(hash.Hash{}, map[string]entity.Entity{"doc": vb, "stable": pfEnt("stable")}, nil)
	if err != nil {
		return "rig: base: " + err.Error()
	}
	c, err := w.commitAt(base, map[string]entity.Entity{"doc": vc}, nil)
	if err != nil {
		return "rig: the change: " + err.Error()
	}
	// cherry-pick: the head made the same change itself. revert: the head
	// already undid it.
	parent, bound := base, vc
	if op == "revert" {
		parent, bound = c, vb
	}
	local, err := w.commitAt(parent, map[string]entity.Entity{"doc": bound, "other": pfEnt("the head's own write")}, nil)
	if err != nil {
		return "rig: the local head: " + err.Error()
	}
	a, msg := w.pick(op, c, "")
	if msg != "" {
		return msg
	}
	if a.word != w10Applied(a) || !a.version.IsZero() || len(a.conflicts) != 0 {
		return fmt.Sprintf("answered %s %v version %s, want %s and no version", a.word, a.conflicts, a.version, w10Applied(a))
	}
	if h, err := revHead(ctx, client, w.prefix); err != nil || h != local {
		return fmt.Sprintf("a pick that writes nothing moved head to %s (%v)", h, err)
	}
	return ""
}

// pickAsPubReader cherry-picks v under a dispatch capability that may run the
// pick over the prefix and `get` only the prefix itself and pub/*: the
// narrower reader §19.4 is about.
func (w *pfWire) pickAsPubReader(v hash.Hash) (w10Pick, string) {
	abs := "/" + string(w.c.RemotePeerID()) + "/" + w.prefix
	capEnt, capSig, err := w.c.CreateDispatchCapabilityWithGrants([]types.GrantEntry{
		{
			Handlers:   types.CapabilityScope{Include: []string{"system/revision"}},
			Resources:  types.CapabilityScope{Include: []string{abs, abs + "*"}},
			Operations: types.CapabilityScope{Include: []string{"cherry-pick"}},
		},
		{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{abs, abs + "pub/*"}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
		},
		{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{abs + "*"}},
			Operations: types.CapabilityScope{Include: []string{"put"}},
		},
	})
	if err != nil {
		return w10Pick{}, "rig: the narrow capability: " + err.Error()
	}
	params, err := types.RevisionCherryPickParamsData{Prefix: w.prefix, Version: v}.ToEntity()
	if err != nil {
		return w10Pick{}, err.Error()
	}
	env, _, err := w.c.SendExecuteWithCap(w.ctx, fmt.Sprintf("entity://%s/system/revision", w.c.RemotePeerID()), "cherry-pick",
		params, &types.ResourceTarget{Targets: []string{w.prefix}}, capEnt, capSig, nil)
	if err != nil {
		return w10Pick{}, "cherry-pick: " + err.Error()
	}
	resp, err := types.ExecuteResponseDataFromEntity(env.Root)
	if err != nil {
		return w10Pick{}, "decode the response: " + err.Error()
	}
	if resp.Status != 200 {
		return w10Pick{status: resp.Status, code: revisionErrorCode(resp)}, fmt.Sprintf("cherry-pick under get on the prefix and pub/* answered %d %s, want 200", resp.Status, revisionErrorCode(resp))
	}
	var res types.RevisionCherryPickResultData
	if _, err := decodeRevisionResult(resp, &res); err != nil {
		return w10Pick{}, err.Error()
	}
	return w10Pick{op: "cherry-pick", status: 200, word: res.Status, version: res.Version, conflicts: res.Conflicts}, ""
}
