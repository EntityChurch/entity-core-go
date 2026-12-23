package validate

// revision_perfile: the per-file merge's rows, over the wire.
//
// Per-file (PROPOSAL-EACH-FILE-IS-DECIDED-BY-ITS-OWN-WRITES-A-SYNC-MERGE-
// DECIDES-NOTHING-AND-A-CONFLICT-TRAVELS-IN-THE-VERSION, DRAFT 8) is a build
// switch at every seat that has it, so this category runs only when the
// operator says the target is a per-file build (-perfile). Without it the
// category is SKIP "not asked": a probe that guessed would read a broken
// per-file peer as "not per-file" and skip the rows that should fail.
//
// The rows read what a version IS, not what a peer says about it: the
// version entry through `log` (start_at), and its tree through
// `fetch-entities` with the version's root as the snapshot, every entity
// bound to its key (entity.VerifyIncludedKeyBinding). So a record, a marker
// and a binding are read from the version's own bytes.
//
// The merge answer's status word is read by two rows only, as DRAFT 9 §16.1
// rules it: rev_pf_merge_word (a conflict the merge computes, and none) and
// rev_pf_merge_word_inherited (one every member already records, which the
// answer does not count). Every other row reads `conflicts` and the version.
//
// These are single-peer forms: several writers are branches of one prefix on
// one peer (checkout a version, write, commit). Not here yet: the many-peer
// forms (REV-CONFLICT-TRAVELS across peers, REV-ASKED-MERGE-DECIDES through
// pull), and every row that needs a version arriving from outside — a merge
// takes nothing a caller supplies (A-67 §14.1), so REV-DERIVED-MISMATCH-
// REFUSED and REV-DERIVED-NOT-A-COVER need a remote serving a forged version.

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

const catRevisionPerFile = "revision_perfile"

// The category runs against every target: EXTENSION-REVISION 4.0 folded the
// per-file merge, so a kernel that is not per-file is not 4.0 and FAILs its
// rows (arch -19-h A-19h-1). It was SKIP unless asked (validate-peer
// -perfile) while per-file was a build switch.

func runRevisionPerFile(ctx context.Context, client *PeerClient) []CheckResult {
	r := NewCheckRunner(catRevisionPerFile)

	r.Declare("rev_pf_sync_order_free", "EXTENSION-REVISION 4.0 §11.2a (REV-SYNC-ORDER-FREE, single-peer form; folded from PROPOSAL-EACH-FILE-IS-DECIDED-BY-ITS-OWN-WRITES-A-SYNC-MERGE-DECIDES-NOTHING-AND-A-CONFLICT-TRAVELS-IN-THE-VERSION §3): three writes to one path merged in three orders are one version, whose parents are the three writes, marked derived, with one record naming all three")
	r.Declare("rev_pf_record_is_in_the_version", "EXTENSION-REVISION 4.0 §11.2a (REV-CONFLICT-TRAVELS, single-peer form; folded from PROPOSAL-EACH-FILE-IS-DECIDED-BY-ITS-OWN-WRITES-A-SYNC-MERGE-DECIDES-NOTHING-AND-A-CONFLICT-TRAVELS-IN-THE-VERSION §4): an open conflict's record is bound in the version's own tree at .conflicts/{p}, naming each frontier write's version and entity")
	r.Declare("rev_pf_derived_writes_nothing", "EXTENSION-REVISION 4.0 §11.2a (REV-DERIVED-WRITES-NOTHING; folded from PROPOSAL-EACH-FILE-IS-DECIDED-BY-ITS-OWN-WRITES-A-SYNC-MERGE-DECIDES-NOTHING-AND-A-CONFLICT-TRAVELS-IN-THE-VERSION §4): a commit on top of a sync merge that writes another path leaves the conflict open, its record carried unchanged")
	r.Declare("rev_pf_accept_binds_the_marker", "EXTENSION-REVISION 4.0 §11.2a (REV-WRITER-RECORDS, the marker arms; REV-RESOLVE-BY-ACCEPT; folded from PROPOSAL-EACH-FILE-IS-DECIDED-BY-ITS-OWN-WRITES-A-SYNC-MERGE-DECIDES-NOTHING-AND-A-CONFLICT-TRAVELS-IN-THE-VERSION §15.2, §13.2): removing the record binds the marker at .conflicts/{p} and keeps what p showed; a commit elsewhere on top carries the marker; an older write going in reopens nothing")
	r.Declare("rev_pf_resolve_twice", "EXTENSION-REVISION 4.0 §11.2a (REV-RESOLVE-TWICE; folded from PROPOSAL-EACH-FILE-IS-DECIDED-BY-ITS-OWN-WRITES-A-SYNC-MERGE-DECIDES-NOTHING-AND-A-CONFLICT-TRAVELS-IN-THE-VERSION §4): two resolutions of one conflict, neither descending from the other, are a new open conflict between the two")
	r.Declare("rev_pf_delete_against_an_edit", "EXTENSION-REVISION 4.0 §11.2a (REV-PRESERVE-ON-CONFLICT; folded from PROPOSAL-EACH-FILE-IS-DECIDED-BY-ITS-OWN-WRITES-A-SYNC-MERGE-DECIDES-NOTHING-AND-A-CONFLICT-TRAVELS-IN-THE-VERSION §2.3, §10.5): a delete binds the marker; against an edit, the edit is shown — under the default preserve-on-conflict with no record, under manual with a record naming both, the delete with no entity")
	r.Declare("rev_pf_no_spurious_conflict", "EXTENSION-REVISION 4.0 §11.2a (REV-NO-SPURIOUS-CONFLICT; folded from PROPOSAL-EACH-FILE-IS-DECIDED-BY-ITS-OWN-WRITES-A-SYNC-MERGE-DECIDES-NOTHING-AND-A-CONFLICT-TRAVELS-IN-THE-VERSION §3): the criss-cross; a later edit on one side of two heads that each show the conflict is bound, with no record")

	r.Declare("rev_pf_agreed_path_stands", "EXTENSION-REVISION 4.0 §11.2a (REV-AGREED-PATH-STANDS, both arms; folded from PROPOSAL-EACH-FILE-IS-DECIDED-BY-ITS-OWN-WRITES-A-SYNC-MERGE-DECIDES-NOTHING-AND-A-CONFLICT-TRAVELS-IN-THE-VERSION §12.2, §15.1): a decision a version carries without a record stands under a later rule, against a member synced after it and against one only behind at p; a later delete against an edit is decided under the new rule")
	r.Declare("rev_pf_asked_merge_decides", "EXTENSION-REVISION 4.0 §11.2a (REV-ASKED-MERGE-DECIDES, single-peer form; folded from PROPOSAL-EACH-FILE-IS-DECIDED-BY-ITS-OWN-WRITES-A-SYNC-MERGE-DECIDES-NOTHING-AND-A-CONFLICT-TRAVELS-IN-THE-VERSION §5, §15.2): a merge asked for with source-wins over an open conflict is a writing version on the cover, binds the remote's write and the marker at .conflicts/p, and the sync merge of the same writes going in after it reopens nothing")

	r.Declare("rev_pf_asked_side_is_what_one_head_holds", "EXTENSION-REVISION 4.0 §11.2a (REV-ASKED-MERGE-DECIDES, the side; folded from PROPOSAL-EACH-FILE-IS-DECIDED-BY-ITS-OWN-WRITES-A-SYNC-MERGE-DECIDES-NOTHING-AND-A-CONFLICT-TRAVELS-IN-THE-VERSION §5): source-wins takes the frontier writes reachable from the remote and not the local head; a write both hold is no one's side, so with the local head holding a and gone on and the remote holding a and b, doc takes b")

	r.Declare("rev_pf_asked_merge_on_a_fast_forward", "EXTENSION-REVISION 4.0 §11.2a (REV-ASKED-MERGE-DECIDES, a one-member cover; folded from PROPOSAL-EACH-FILE-IS-DECIDED-BY-ITS-OWN-WRITES-A-SYNC-MERGE-DECIDES-NOTHING-AND-A-CONFLICT-TRAVELS-IN-THE-VERSION §5, §16.4): the local head a is behind c, a commit on the sync merge of a and b that carries doc open; merging c with source-wins decides doc in a writing version whose one parent is c, binding b's write and the marker at .conflicts/doc; with target-wins no write is the local head's own, so it is the fast-forward to c")
	r.Declare("rev_pf_resolve_reads_the_record_in_the_tree", "EXTENSION-REVISION 4.0 §2.2, §4.4.5 (resolve does one of a person's writes in one act; the reading proposed as py's SA-PY-187; no §11.2a row; folded from PROPOSAL-EACH-FILE-IS-DECIDED-BY-ITS-OWN-WRITES-A-SYNC-MERGE-DECIDES-NOTHING-AND-A-CONFLICT-TRAVELS-IN-THE-VERSION §4, §6.1, §11.2, §13.2): after a sync merge leaves doc open, resolve naming the entity doc shows answers 200 with remaining_conflicts 0; naming the other write's entity, bound at neither doc nor a kept copy, answers 404 resolved_not_found; a second resolve answers 404 no_conflict; the next commit binds what doc showed and the marker at .conflicts/doc")
	r.Declare("rev_pf_merge_word", "EXTENSION-REVISION 4.0 §3.6 step 4 (the word a merge answers; no §11.2a row; folded from PROPOSAL-EACH-FILE-IS-DECIDED-BY-ITS-OWN-WRITES-A-SYNC-MERGE-DECIDES-NOTHING-AND-A-CONFLICT-TRAVELS-IN-THE-VERSION §16.1): a sync merge that leaves a conflict open at a path it computes answers merged_with_conflicts naming it, and its dry run would_conflict; one that leaves none open answers merged, and its dry run would_merge")
	r.Declare("rev_pf_merge_word_inherited", "EXTENSION-REVISION 4.0 §3.6 step 4 (a conflict the merge does not compute is not counted; no §11.2a row; folded from PROPOSAL-EACH-FILE-IS-DECIDED-BY-ITS-OWN-WRITES-A-SYNC-MERGE-DECIDES-NOTHING-AND-A-CONFLICT-TRAVELS-IN-THE-VERSION §16.1): two commits on top of one open conflict, each writing another path, merge as merged naming nothing, and the dry run would_merge; the version still records the conflict at .conflicts/{p}")
	r.Declare("rev_pf_leftover_record_is_not_a_write", "EXTENSION-REVISION 4.0 §11.2a (REV-LEFTOVER-RECORD-IS-NOT-A-WRITE, both shapes; folded from PROPOSAL-EACH-FILE-IS-DECIDED-BY-ITS-OWN-WRITES-A-SYNC-MERGE-DECIDES-NOTHING-AND-A-CONFLICT-TRAVELS-IN-THE-VERSION §11.2, §13.2, §15.2): the live tree holds a record at .conflicts/doc its head does not bind — the old record over an accept's marker, or an older record over the newer one of a conflict still open — and a commit writes another path; that version binds its head's marker or record and what doc showed, and a write to doc from the first conflict, going in, is open against doc's real frontier")
	r.Declare("rev_pf_accept_closes_where_it_goes_in", "EXTENSION-REVISION 4.0 §11.2a (REV-ACCEPT-IS-AN-ABSENCE, single-peer form; folded from PROPOSAL-EACH-FILE-IS-DECIDED-BY-ITS-OWN-WRITES-A-SYNC-MERGE-DECIDES-NOTHING-AND-A-CONFLICT-TRAVELS-IN-THE-VERSION §11.2, §13.2): a version that still holds doc open, a commit elsewhere on the sync merge, goes in with the accept in either order; the merge leaves doc closed, binds what doc showed, and binds no record at .conflicts/doc")
	r.Declare(rowPfResolveEditedCopy, refPfResolveEditedCopy)
	r.Declare(rowPfResolveUnitOnly, refPfResolveUnitOnly)
	r.Declare(rowPfAskedNothingIn, refPfAskedNothingIn)
	r.Declare(rowPfPickDecides, refPfPickDecides)
	r.Declare(rowPfPickOverOpen, refPfPickOverOpen)
	declareRevisionPerFileD11(r)
	declareRevisionPerFileD12(r)
	declareRevisionPerFileRev40(r)
	declareRevisionPerFileAm14(r)
	declareRevisionPerFileAskedWord(r)

	r.Run("rev_pf_sync_order_free", func() CheckOutcome {
		w := newPfWire(ctx, client, "pforder")
		base, err := w.commitAt(hash.Hash{}, map[string]entity.Entity{"doc": pfEnt("base"), "stable": pfEnt("stable")}, nil)
		if err != nil {
			return FailCheck("rig: base: " + err.Error())
		}
		var writes []hash.Hash
		var ents []hash.Hash
		for i := range 3 {
			e := pfEnt(fmt.Sprintf("w%d", i))
			v, err := w.commitAt(base, map[string]entity.Entity{"doc": e}, nil)
			if err != nil {
				return FailCheck(fmt.Sprintf("rig: write %d: %s", i, err))
			}
			writes = append(writes, v)
			ents = append(ents, e.ContentHash)
		}
		a, b, c := writes[0], writes[1], writes[2]
		var got []hash.Hash
		for _, order := range [][3]hash.Hash{{a, b, c}, {b, c, a}, {c, a, b}} {
			m1, err := w.merge(order[0], order[1])
			if err != nil {
				return FailCheck("merge: " + err.Error())
			}
			m2, err := w.merge(m1.Version, order[2])
			if err != nil {
				return FailCheck("merge: " + err.Error())
			}
			got = append(got, m2.Version)
		}
		if got[0] != got[1] || got[1] != got[2] {
			return FailCheck(fmt.Sprintf("three orders of going in gave %s, %s, %s: two peers holding the same three writes would hold different versions", got[0], got[1], got[2]))
		}
		v := got[0]
		ver, err := w.entry(v)
		if err != nil {
			return FailCheck("read the version: " + err.Error())
		}
		if !slices.Equal(ver.Parents, pfSorted(writes)) {
			return FailCheck(fmt.Sprintf("the version's parents are %v, want the three writes sorted %v (its cover, §10.4)", ver.Parents, pfSorted(writes)))
		}
		if !ver.Derived {
			return FailCheck("the version writes nothing and is not marked derived (§9.2)")
		}
		rec, out, ok := w.mustRecord(ver.Root, "doc")
		if !ok {
			return out
		}
		if msg := rec.names(writes, ents); msg != "" {
			return FailCheck(msg)
		}
		return PassCheck(fmt.Sprintf("three orders → one version %s, parents the three writes, derived, one record naming all three", v))
	})

	r.Run("rev_pf_record_is_in_the_version", func() CheckOutcome {
		w := newPfWire(ctx, client, "pfrec")
		f, out, ok := w.fork("doc", 2)
		if !ok {
			return out
		}
		m, err := w.merge(f.writes[0], f.writes[1])
		if err != nil {
			return FailCheck("merge: " + err.Error())
		}
		if !slices.Contains(m.Conflicts, "doc") {
			return FailCheck(fmt.Sprintf("two edits of doc merged with conflicts %v: doc is not open", m.Conflicts))
		}
		ver, err := w.entry(m.Version)
		if err != nil {
			return FailCheck("read the version: " + err.Error())
		}
		rec, out, ok := w.mustRecord(ver.Root, "doc")
		if !ok {
			return out
		}
		if msg := rec.names(f.writes, f.ents); msg != "" {
			return FailCheck(msg)
		}
		shown, bound, err := w.at(ver.Root, "doc")
		if err != nil {
			return FailCheck("read doc: " + err.Error())
		}
		if !bound || !slices.Contains(f.ents, shown) {
			return FailCheck(fmt.Sprintf("doc binds %s (bound %v), want one of the two edits (§2.3: an edit is shown)", shown, bound))
		}
		if !rec.Shown.IsZero() && rec.Shown != shown {
			return FailCheck(fmt.Sprintf("the record says %s is shown, the version binds %s", rec.Shown, shown))
		}
		return PassCheck("the record is in the version's tree at .conflicts/doc, naming both writes; doc shows one of them")
	})

	r.Run("rev_pf_derived_writes_nothing", func() CheckOutcome {
		w := newPfWire(ctx, client, "pfderiv")
		f, out, ok := w.fork("doc", 2)
		if !ok {
			return out
		}
		m, err := w.merge(f.writes[0], f.writes[1])
		if err != nil {
			return FailCheck("merge: " + err.Error())
		}
		mv, err := w.entry(m.Version)
		if err != nil {
			return FailCheck("read the merge: " + err.Error())
		}
		recM, out, ok := w.mustRecordHash(mv.Root, "doc")
		if !ok {
			return out
		}
		d, err := w.commitAt(m.Version, map[string]entity.Entity{"other": pfEnt("elsewhere")}, nil)
		if err != nil {
			return FailCheck("rig: commit elsewhere: " + err.Error())
		}
		dv, err := w.entry(d)
		if err != nil {
			return FailCheck("read the commit: " + err.Error())
		}
		if !slices.Equal(dv.Parents, []hash.Hash{m.Version}) || dv.Derived {
			return FailCheck(fmt.Sprintf("the commit on top has parents %v derived %v, want [%s] and writing", dv.Parents, dv.Derived, m.Version))
		}
		recD, bound, err := w.at(dv.Root, ".conflicts/doc")
		if err != nil {
			return FailCheck("read .conflicts/doc: " + err.Error())
		}
		if !bound || recD != recM {
			return FailCheck(fmt.Sprintf("a commit that writes only `other` binds .conflicts/doc = %s (bound %v), want the merge's record %s carried: the conflict closed without anyone writing doc", recD, bound, recM))
		}
		docM, _, _ := w.at(mv.Root, "doc")
		docD, _, err := w.at(dv.Root, "doc")
		if err != nil || docD != docM {
			return FailCheck(fmt.Sprintf("doc moved from %s to %s in a commit that did not write it", docM, docD))
		}
		return PassCheck("a commit elsewhere on a sync merge carries the record and doc unchanged")
	})

	r.Run("rev_pf_accept_binds_the_marker", func() CheckOutcome {
		w := newPfWire(ctx, client, "pfaccept")
		f, out, ok := w.fork("doc", 2)
		if !ok {
			return out
		}
		m, err := w.merge(f.writes[0], f.writes[1])
		if err != nil {
			return FailCheck("merge: " + err.Error())
		}
		mv, err := w.entry(m.Version)
		if err != nil {
			return FailCheck("read the merge: " + err.Error())
		}
		shown, _, err := w.at(mv.Root, "doc")
		if err != nil {
			return FailCheck("read doc: " + err.Error())
		}
		if _, out, ok := w.mustRecordHash(mv.Root, "doc"); !ok {
			return out
		}
		x, err := w.commitAt(m.Version, nil, []string{".conflicts/doc"})
		if err != nil {
			return FailCheck("accept (remove .conflicts/doc, commit): " + err.Error())
		}
		xv, err := w.entry(x)
		if err != nil {
			return FailCheck("read the accept: " + err.Error())
		}
		if msg := w.wantMarker(xv.Root, ".conflicts/doc", "the accept"); msg != "" {
			return FailCheck(msg)
		}
		if got, _, err := w.at(xv.Root, "doc"); err != nil || got != shown {
			return FailCheck(fmt.Sprintf("the accept binds doc %s, want what was shown, %s (§15.3)", got, shown))
		}
		y, err := w.commitAt(x, map[string]entity.Entity{"other": pfEnt("after")}, nil)
		if err != nil {
			return FailCheck("rig: commit elsewhere: " + err.Error())
		}
		yv, err := w.entry(y)
		if err != nil {
			return FailCheck("read the commit: " + err.Error())
		}
		if msg := w.wantMarker(yv.Root, ".conflicts/doc", "a commit elsewhere on the accept"); msg != "" {
			return FailCheck(msg + " (§15.2: a writing version carries every marker its base binds)")
		}
		back, err := w.merge(y, f.writes[0])
		if err != nil {
			return FailCheck("an older write going in: " + err.Error())
		}
		if len(back.Conflicts) != 0 || (!back.Version.IsZero() && back.Version != y) {
			return FailCheck(fmt.Sprintf("an older write going in after the accept answered version %s conflicts %v: the accept descends from it, so nothing moves", back.Version, back.Conflicts))
		}
		return PassCheck("the accept binds the marker at .conflicts/doc and keeps the shown doc; a commit on top carries the marker; an older write reopens nothing")
	})

	r.Run("rev_pf_resolve_twice", func() CheckOutcome {
		w := newPfWire(ctx, client, "pftwice")
		f, out, ok := w.fork("doc", 2)
		if !ok {
			return out
		}
		m, err := w.merge(f.writes[0], f.writes[1])
		if err != nil {
			return FailCheck("merge: " + err.Error())
		}
		ex, ey := pfEnt("resolved-x"), pfEnt("resolved-y")
		x, err := w.commitAt(m.Version, map[string]entity.Entity{"doc": ex}, nil)
		if err != nil {
			return FailCheck("rig: resolve x: " + err.Error())
		}
		y, err := w.commitAt(m.Version, map[string]entity.Entity{"doc": ey}, nil)
		if err != nil {
			return FailCheck("rig: resolve y: " + err.Error())
		}
		for _, v := range []hash.Hash{x, y} {
			vv, err := w.entry(v)
			if err != nil {
				return FailCheck("read a resolution: " + err.Error())
			}
			if rec, bound, err := w.at(vv.Root, ".conflicts/doc"); err != nil || (bound && !pfIsMarker(rec)) {
				return FailCheck(fmt.Sprintf("a resolution that writes doc still binds a record at .conflicts/doc (%s): a record outlived its conflict (§4)", rec))
			}
		}
		n, err := w.merge(x, y)
		if err != nil {
			return FailCheck("merge the resolutions: " + err.Error())
		}
		if !slices.Contains(n.Conflicts, "doc") {
			return FailCheck(fmt.Sprintf("two resolutions merged with conflicts %v: doc is not open", n.Conflicts))
		}
		nv, err := w.entry(n.Version)
		if err != nil {
			return FailCheck("read the merge: " + err.Error())
		}
		rec, out, ok := w.mustRecord(nv.Root, "doc")
		if !ok {
			return out
		}
		if msg := rec.names([]hash.Hash{x, y}, []hash.Hash{ex.ContentHash, ey.ContentHash}); msg != "" {
			return FailCheck(msg + " — want the two resolutions, not the writes they superseded")
		}
		return PassCheck("two resolutions are a new open conflict naming exactly the two")
	})

	r.Run("rev_pf_delete_against_an_edit", func() CheckOutcome {
		// One delete and one edit of doc off one base, gone in; rule is the
		// base's .merge-rule entry, or none.
		run := func(suffix string, rule map[string]string) (pfDelEdit, CheckOutcome, bool) {
			w := newPfWire(ctx, client, suffix)
			set := map[string]entity.Entity{"doc": pfEnt("base"), "stable": pfEnt("stable")}
			if rule != nil {
				set[".merge-rule"] = mustCreateEntity(types.TypeRevisionMergeRule, map[string]any{"rules": []any{rule}})
			}
			base, err := w.commitAt(hash.Hash{}, set, nil)
			if err != nil {
				return pfDelEdit{}, FailCheck("rig: base: " + err.Error()), false
			}
			d, err := w.commitAt(base, nil, []string{"doc"})
			if err != nil {
				return pfDelEdit{}, FailCheck("rig: delete: " + err.Error()), false
			}
			dv, err := w.entry(d)
			if err != nil {
				return pfDelEdit{}, FailCheck("read the delete: " + err.Error()), false
			}
			if msg := w.wantMarker(dv.Root, "doc", "the delete"); msg != "" {
				return pfDelEdit{}, FailCheck(msg + " (§10.5: a delete is a write of the marker; absence is no opinion)"), false
			}
			e := pfEnt("edit")
			ed, err := w.commitAt(base, map[string]entity.Entity{"doc": e}, nil)
			if err != nil {
				return pfDelEdit{}, FailCheck("rig: edit: " + err.Error()), false
			}
			m, err := w.merge(d, ed)
			if err != nil {
				return pfDelEdit{}, FailCheck("merge: " + err.Error()), false
			}
			mv, err := w.entry(m.Version)
			if err != nil {
				return pfDelEdit{}, FailCheck("read the merge: " + err.Error()), false
			}
			if got, _, err := w.at(mv.Root, "doc"); err != nil || got != e.ContentHash {
				return pfDelEdit{}, FailCheck(fmt.Sprintf("doc binds %s, want the edit %s: an edit is shown while one is in the frontier (§2.3)", got, e.ContentHash)), false
			}
			return pfDelEdit{w: w, del: d, edit: ed, editEnt: e.ContentHash, merged: m, root: mv.Root}, CheckOutcome{}, true
		}

		// The default, preserve-on-conflict (EXTENSION-REVISION §2.3): the
		// edit, and no record.
		def, out, ok := run("pfdeldef", nil)
		if !ok {
			return out
		}
		if rec, bound, err := def.w.at(def.root, ".conflicts/doc"); err != nil || (bound && !pfIsMarker(rec)) {
			return FailCheck(fmt.Sprintf("under the default preserve-on-conflict a delete against an edit bound a record at .conflicts/doc (%s, err %v): it records no conflict (§2.3)", rec, err))
		}
		if slices.Contains(def.merged.Conflicts, "doc") {
			return FailCheck("under the default preserve-on-conflict the merge answered doc as a conflict")
		}

		// Under manual: a record naming both, the delete with no entity. go
		// and rust read "under manual" as manual + three-way-fallthrough
		// (rust -17-f §3.4 asks arch to say so).
		man, out, ok := run("pfdelman", map[string]string{"pattern": "*", "strategy": "manual", "deletion_resolution": "three-way-fallthrough"})
		if !ok {
			return out
		}
		rec, out, ok := man.w.mustRecord(man.root, "doc")
		if !ok {
			return out
		}
		if msg := rec.names([]hash.Hash{man.del, man.edit}, []hash.Hash{{}, man.editEnt}); msg != "" {
			return FailCheck("under manual: " + msg)
		}
		return PassCheck("a delete binds the marker; against an edit the edit is shown, with no record by default and a record naming both (the delete with no entity) under manual")
	})

	r.Run("rev_pf_no_spurious_conflict", func() CheckOutcome {
		w := newPfWire(ctx, client, "pfcross")
		base, err := w.commitAt(hash.Hash{}, map[string]entity.Entity{"doc": pfEnt("base")}, nil)
		if err != nil {
			return FailCheck("rig: base: " + err.Error())
		}
		var vs [4]hash.Hash
		for i, set := range []map[string]entity.Entity{
			{"doc": pfEnt("x")}, {"doc": pfEnt("y")}, {"o1": pfEnt("o1")}, {"o2": pfEnt("o2")},
		} {
			if vs[i], err = w.commitAt(base, set, nil); err != nil {
				return FailCheck("rig: " + err.Error())
			}
		}
		p, q, o1, o2 := vs[0], vs[1], vs[2], vs[3]
		h1, err := w.mergeAll(p, q, o1)
		if err != nil {
			return FailCheck("rig: h1: " + err.Error())
		}
		h2, err := w.mergeAll(q, p, o2)
		if err != nil {
			return FailCheck("rig: h2: " + err.Error())
		}
		for _, h := range []hash.Hash{h1, h2} {
			hv, err := w.entry(h)
			if err != nil {
				return FailCheck("read a head: " + err.Error())
			}
			if _, out, ok := w.mustRecordHash(hv.Root, "doc"); !ok {
				return out
			}
		}
		later := pfEnt("later")
		l, err := w.commitAt(h1, map[string]entity.Entity{"doc": later}, nil)
		if err != nil {
			return FailCheck("rig: the later edit: " + err.Error())
		}
		for _, pair := range [][2]hash.Hash{{l, h2}, {h2, l}} {
			g, err := w.merge(pair[0], pair[1])
			if err != nil {
				return FailCheck("merge: " + err.Error())
			}
			if slices.Contains(g.Conflicts, "doc") {
				return FailCheck(fmt.Sprintf("going in from %s answered doc as a conflict: the later edit descends from both x and y", pair[0]))
			}
			gv, err := w.entry(g.Version)
			if err != nil {
				return FailCheck("read the merge: " + err.Error())
			}
			if got, _, err := w.at(gv.Root, "doc"); err != nil || got != later.ContentHash {
				return FailCheck(fmt.Sprintf("doc binds %s, want the later edit %s", got, later.ContentHash))
			}
			if rec, bound, err := w.at(gv.Root, ".conflicts/doc"); err != nil || (bound && !pfIsMarker(rec)) {
				return FailCheck(fmt.Sprintf("a record at .conflicts/doc (%s) where one write supersedes every other", rec))
			}
		}
		return PassCheck("criss-cross: the later edit is bound in both orders, with no record")
	})

	r.Run("rev_pf_agreed_path_stands", func() CheckOutcome {
		w := newPfWire(ctx, client, "pfagree")
		rule := func(dr string) entity.Entity {
			return mustCreateEntity(types.TypeRevisionMergeRule, map[string]any{"rules": []any{map[string]string{"pattern": "*", "strategy": "manual", "deletion_resolution": dr}}})
		}
		base, err := w.commitAt(hash.Hash{}, map[string]entity.Entity{"doc": pfEnt("o"), ".merge-rule": rule("preserve-on-conflict")}, nil)
		if err != nil {
			return FailCheck("rig: base: " + err.Error())
		}
		// The stale member: synced before d and e, writes q only.
		z, err := w.commitAt(base, map[string]entity.Entity{"q": pfEnt("z")}, nil)
		if err != nil {
			return FailCheck("rig: the stale member: " + err.Error())
		}
		d, err := w.commitAt(base, nil, []string{"doc"})
		if err != nil {
			return FailCheck("rig: delete: " + err.Error())
		}
		e := pfEnt("e")
		ed, err := w.commitAt(base, map[string]entity.Entity{"doc": e}, nil)
		if err != nil {
			return FailCheck("rig: edit: " + err.Error())
		}
		x0, err := w.merge(d, ed)
		if err != nil {
			return FailCheck("rig: delete against edit: " + err.Error())
		}
		// The rule changes to deletion-wins, on top of the decision.
		x, err := w.commitAt(x0.Version, map[string]entity.Entity{".merge-rule": rule("deletion-wins")}, nil)
		if err != nil {
			return FailCheck("rig: change the rule: " + err.Error())
		}
		// The member synced after d and e.
		z2, err := w.commitAt(x0.Version, map[string]entity.Entity{"q2": pfEnt("z2")}, nil)
		if err != nil {
			return FailCheck("rig: the synced member: " + err.Error())
		}
		var g hash.Hash
		for _, arm := range []struct {
			name  string
			other hash.Hash
		}{{"a member synced after the decision", z2}, {"a member only behind at doc (DRAFT 8 §15.1)", z}} {
			m, err := w.merge(x, arm.other)
			if err != nil {
				return FailCheck(arm.name + ": merge: " + err.Error())
			}
			mv, err := w.entry(m.Version)
			if err != nil {
				return FailCheck(arm.name + ": read the merge: " + err.Error())
			}
			got, bound, err := w.at(mv.Root, "doc")
			if err != nil {
				return FailCheck(arm.name + ": read doc: " + err.Error())
			}
			if !bound || got != e.ContentHash {
				return FailCheck(fmt.Sprintf("%s: doc binds %s (bound %v), want the edit %s: the decision preserve-on-conflict made stands under the later rule until someone writes doc", arm.name, got, bound, e.ContentHash))
			}
			if rec, bound, err := w.at(mv.Root, ".conflicts/doc"); err != nil || (bound && !pfIsMarker(rec)) {
				return FailCheck(fmt.Sprintf("%s: a record at .conflicts/doc (%s)", arm.name, rec))
			}
			g = m.Version
		}
		// A later delete against an edit is decided by the new rule.
		d2, err := w.commitAt(g, nil, []string{"doc"})
		if err != nil {
			return FailCheck("rig: the later delete: " + err.Error())
		}
		e2, err := w.commitAt(g, map[string]entity.Entity{"doc": pfEnt("e2")}, nil)
		if err != nil {
			return FailCheck("rig: the later edit: " + err.Error())
		}
		m2, err := w.merge(d2, e2)
		if err != nil {
			return FailCheck("the later merge: " + err.Error())
		}
		m2v, err := w.entry(m2.Version)
		if err != nil {
			return FailCheck("read the later merge: " + err.Error())
		}
		if got, bound, err := w.at(m2v.Root, "doc"); err != nil || (bound && !pfIsMarker(got)) {
			return FailCheck(fmt.Sprintf("a delete against an edit after the rule became deletion-wins binds doc %s (err %v): the new rule does not decide the new frontier", got, err))
		}
		return PassCheck("the decision stands under the later rule against both members; a later delete against an edit is decided by the new rule")
	})

	r.Run("rev_pf_asked_merge_decides", func() CheckOutcome {
		w := newPfWire(ctx, client, "pfasked")
		f, out, ok := w.fork("doc", 2)
		if !ok {
			return out
		}
		a, b := f.writes[0], f.writes[1]
		sync, err := w.merge(a, b)
		if err != nil {
			return FailCheck("rig: the sync merge: " + err.Error())
		}
		if !slices.Contains(sync.Conflicts, "doc") {
			return FailCheck(fmt.Sprintf("rig: the sync merge of two edits answered conflicts %v", sync.Conflicts))
		}
		asked, err := w.mergeWith(a, b, "source-wins")
		if err != nil {
			return FailCheck("merge with source-wins: " + err.Error())
		}
		if slices.Contains(asked.Conflicts, "doc") {
			return FailCheck(fmt.Sprintf("a merge asked for with source-wins answered doc open (conflicts %v): the remote's side is one write, so the caller decided it", asked.Conflicts))
		}
		av, err := w.entry(asked.Version)
		if err != nil {
			return FailCheck("read the asked merge: " + err.Error())
		}
		if av.Derived {
			return FailCheck("the asked merge is marked derived: its decision is a write (§5)")
		}
		if !slices.Equal(av.Parents, pfSorted([]hash.Hash{a, b})) {
			return FailCheck(fmt.Sprintf("the asked merge's parents are %v, want the cover %v", av.Parents, pfSorted([]hash.Hash{a, b})))
		}
		if got, _, err := w.at(av.Root, "doc"); err != nil || got != f.ents[1] {
			return FailCheck(fmt.Sprintf("doc binds %s, want the remote's write %s (source-wins)", got, f.ents[1]))
		}
		if msg := w.wantMarker(av.Root, ".conflicts/doc", "the asked merge"); msg != "" {
			return FailCheck(msg + " (§15.2: a writing version that writes a unit its base records binds the marker)")
		}
		back, err := w.merge(asked.Version, sync.Version)
		if err != nil {
			return FailCheck("the sync merge going in after: " + err.Error())
		}
		if slices.Contains(back.Conflicts, "doc") || (!back.Version.IsZero() && back.Version != asked.Version) {
			return FailCheck(fmt.Sprintf("the sync merge of the same writes going in after the decision answered version %s conflicts %v: the decision descends from every write it names", back.Version, back.Conflicts))
		}
		return PassCheck("source-wins over an open conflict: a writing version on the cover, the remote's write, the marker at .conflicts/doc; the sync merge after it reopens nothing")
	})

	r.Run("rev_pf_asked_side_is_what_one_head_holds", func() CheckOutcome {
		w := newPfWire(ctx, client, "pfside")
		f, out, ok := w.fork("doc", 2)
		if !ok {
			return out
		}
		a, b := f.writes[0], f.writes[1]
		remote, err := w.merge(a, b)
		if err != nil {
			return FailCheck("rig: the remote's sync merge: " + err.Error())
		}
		local, err := w.commitAt(a, map[string]entity.Entity{"q": pfEnt("q")}, nil)
		if err != nil {
			return FailCheck("rig: the local head goes on: " + err.Error())
		}
		asked, err := w.mergeWith(local, remote.Version, "source-wins")
		if err != nil {
			return FailCheck("merge with source-wins: " + err.Error())
		}
		if slices.Contains(asked.Conflicts, "doc") || asked.Version.IsZero() {
			return FailCheck(fmt.Sprintf("source-wins where b is the remote's only side answered version %s conflicts %v: a write both heads hold was read as the remote's side", asked.Version, asked.Conflicts))
		}
		av, err := w.entry(asked.Version)
		if err != nil {
			return FailCheck("read the asked merge: " + err.Error())
		}
		if got, _, err := w.at(av.Root, "doc"); err != nil || got != f.ents[1] {
			return FailCheck(fmt.Sprintf("doc binds %s, want b's %s", got, f.ents[1]))
		}
		return PassCheck("source-wins takes the write only the remote head holds")
	})

	r.Run("rev_pf_asked_merge_on_a_fast_forward", func() CheckOutcome {
		w := newPfWire(ctx, client, "pfaskff")
		f, out, ok := w.fork("doc", 2)
		if !ok {
			return out
		}
		a, b := f.writes[0], f.writes[1]
		sync, err := w.merge(a, b)
		if err != nil {
			return FailCheck("rig: the sync merge: " + err.Error())
		}
		c, err := w.commitAt(sync.Version, map[string]entity.Entity{"q": pfEnt("q")}, nil)
		if err != nil {
			return FailCheck("rig: a commit on the sync merge: " + err.Error())
		}
		ce, err := w.entry(c)
		if err != nil {
			return FailCheck("rig: read c: " + err.Error())
		}
		if _, out, ok := w.mustRecord(ce.Root, "doc"); !ok {
			return out
		}
		tw, err := w.mergeWith(a, c, "target-wins")
		if err != nil {
			return FailCheck("merge with target-wins: " + err.Error())
		}
		if tw.Status != "fast_forward" || tw.Version != c {
			return FailCheck(fmt.Sprintf("target-wins from behind c answered %s %s, want fast_forward to c (%s): a's write is reachable from c, so the local head has no side of its own", tw.Status, tw.Version, c))
		}
		sw, err := w.mergeWith(a, c, "source-wins")
		if err != nil {
			return FailCheck("merge with source-wins: " + err.Error())
		}
		if sw.Version.IsZero() || sw.Version == c || slices.Contains(sw.Conflicts, "doc") {
			return FailCheck(fmt.Sprintf("source-wins from behind c answered %s version %s conflicts %v; want a writing version on c that decides doc (§5: the sync merge here is the fast-forward, and it leaves doc open)", sw.Status, sw.Version, sw.Conflicts))
		}
		sv, err := w.entry(sw.Version)
		if err != nil {
			return FailCheck("read the asked merge: " + err.Error())
		}
		if sv.Derived || !slices.Equal(sv.Parents, []hash.Hash{c}) {
			return FailCheck(fmt.Sprintf("the asked merge has parents %v, derived %v; want one parent, c (%s), and a writing version", sv.Parents, sv.Derived, c))
		}
		if got, _, err := w.at(sv.Root, "doc"); err != nil || got != f.ents[1] {
			return FailCheck(fmt.Sprintf("doc binds %s, want b's write %s, the one reachable from c and not from a", got, f.ents[1]))
		}
		if msg := w.wantMarker(sv.Root, ".conflicts/doc", "the asked merge"); msg != "" {
			return FailCheck(msg + " (§15.2)")
		}
		return PassCheck("from behind a version carrying doc open: target-wins fast-forwards; source-wins mints a writing version on c with b's write and the marker")
	})

	r.Run("rev_pf_resolve_reads_the_record_in_the_tree", func() CheckOutcome {
		w := newPfWire(ctx, client, "pfresolve")
		f, out, ok := w.fork("doc", 2)
		if !ok {
			return out
		}
		sync, err := w.merge(f.writes[0], f.writes[1])
		if err != nil {
			return FailCheck("rig: the sync merge: " + err.Error())
		}
		sv, err := w.entry(sync.Version)
		if err != nil {
			return FailCheck("rig: read the sync merge: " + err.Error())
		}
		rec, out, ok := w.mustRecord(sv.Root, "doc")
		if !ok {
			return out
		}
		other := f.ents[0]
		if other == rec.Shown {
			other = f.ents[1]
		}
		resolve := func(resolved *hash.Hash) (uint, string, types.RevisionResolveResultData, error) {
			var res types.RevisionResolveResultData
			resp, err := client.RevisionExecute(ctx, "resolve", types.RevisionResolveParamsData{Prefix: w.prefix, Path: "doc", Resolved: resolved})
			if err != nil {
				return 0, "", res, err
			}
			if resp.Status != 200 {
				return resp.Status, revisionErrorCode(resp), res, nil
			}
			_, err = decodeRevisionResult(resp, &res)
			return 200, "", res, err
		}
		if st, code, _, err := resolve(&other); err != nil || st != 404 || code != "resolved_not_found" {
			return FailCheck(fmt.Sprintf("resolve naming the write doc does not show (%s), bound at neither doc nor a kept copy, answered %d %q (%v); want 404 resolved_not_found", other, st, code, err))
		}
		shown := rec.Shown
		st, code, res, err := resolve(&shown)
		if err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("resolve naming what doc shows answered %d %q (%v); want 200: the conflict is the record the live tree holds at .conflicts/doc (§11.2), not the retired peer-local store (§6.1)", st, code, err))
		}
		if res.RemainingConflicts != 0 {
			return FailCheck(fmt.Sprintf("remaining_conflicts %d after the only conflict was resolved, want 0", res.RemainingConflicts))
		}
		if st, code, _, err := resolve(&shown); err != nil || st != 404 || code != "no_conflict" {
			return FailCheck(fmt.Sprintf("a second resolve answered %d %q (%v); want 404 no_conflict", st, code, err))
		}
		v, err := revCommit(ctx, client, w.prefix)
		if err != nil {
			return FailCheck("commit after resolve: " + err.Error())
		}
		ve, err := w.entry(v)
		if err != nil {
			return FailCheck("read the commit: " + err.Error())
		}
		if got, _, err := w.at(ve.Root, "doc"); err != nil || got != shown {
			return FailCheck(fmt.Sprintf("the commit after resolve binds %s at doc, want what doc showed (%s)", got, shown))
		}
		if msg := w.wantMarker(ve.Root, ".conflicts/doc", "the commit after resolve"); msg != "" {
			return FailCheck(msg + " (§13.2: in a version the accept is the marker)")
		}
		return PassCheck("resolve reads the record in the tree: the other write not admitted, accept 200 with 0 remaining, a second resolve no_conflict, and the next commit binds doc and the marker")
	})

	r.Run("rev_pf_merge_word", func() CheckOutcome {
		w := newPfWire(ctx, client, "pfword")
		f, out, ok := w.fork("doc", 2)
		if !ok {
			return out
		}
		a, b := f.writes[0], f.writes[1]
		if msg := w.wantWord(a, b, true, "would_conflict", []string{"doc"}); msg != "" {
			return FailCheck("two edits of doc, dry run: " + msg)
		}
		if msg := w.wantWord(a, b, false, "merged_with_conflicts", []string{"doc"}); msg != "" {
			return FailCheck("two edits of doc: " + msg)
		}
		x, err := w.commitAt(f.base, map[string]entity.Entity{"x": pfEnt("x")}, nil)
		if err != nil {
			return FailCheck("rig: a write to x: " + err.Error())
		}
		y, err := w.commitAt(f.base, map[string]entity.Entity{"y": pfEnt("y")}, nil)
		if err != nil {
			return FailCheck("rig: a write to y: " + err.Error())
		}
		if msg := w.wantWord(x, y, true, "would_merge", nil); msg != "" {
			return FailCheck("writes to two files, dry run: " + msg)
		}
		if msg := w.wantWord(x, y, false, "merged", nil); msg != "" {
			return FailCheck("writes to two files: " + msg)
		}
		return PassCheck("a conflict the merge leaves open: merged_with_conflicts [doc], dry run would_conflict [doc]; none: merged, dry run would_merge")
	})

	r.Run("rev_pf_merge_word_inherited", func() CheckOutcome {
		w := newPfWire(ctx, client, "pfinherit")
		f, out, ok := w.fork("doc", 2)
		if !ok {
			return out
		}
		sync, err := w.merge(f.writes[0], f.writes[1])
		if err != nil {
			return FailCheck("rig: the sync merge: " + err.Error())
		}
		if !slices.Contains(sync.Conflicts, "doc") {
			return FailCheck(fmt.Sprintf("rig: the sync merge of two edits answered conflicts %v", sync.Conflicts))
		}
		c, err := w.commitAt(sync.Version, map[string]entity.Entity{"q": pfEnt("q")}, nil)
		if err != nil {
			return FailCheck("rig: a commit on the sync merge: " + err.Error())
		}
		d, err := w.commitAt(sync.Version, map[string]entity.Entity{"r": pfEnt("r")}, nil)
		if err != nil {
			return FailCheck("rig: a second commit on the sync merge: " + err.Error())
		}
		if msg := w.wantWord(c, d, true, "would_merge", nil); msg != "" {
			return FailCheck("two commits on one open conflict, dry run: " + msg + " (§16.1: a conflict every member records is inherited, not counted)")
		}
		m, err := w.merge(c, d)
		if err != nil {
			return FailCheck("merge: " + err.Error())
		}
		if m.Status != "merged" || len(m.Conflicts) != 0 {
			return FailCheck(fmt.Sprintf("two commits on one open conflict answered %s %v, want merged naming nothing (§16.1: a conflict every member records is inherited, not counted)", m.Status, m.Conflicts))
		}
		ver, err := w.entry(m.Version)
		if err != nil {
			return FailCheck("read the version: " + err.Error())
		}
		if _, out, ok := w.mustRecord(ver.Root, "doc"); !ok {
			return out
		}
		return PassCheck("an inherited conflict is not counted: merged, dry run would_merge, and .conflicts/doc is still in the version")
	})

	r.Run("rev_pf_leftover_record_is_not_a_write", func() CheckOutcome {
		// Arm 1: the accepted conflict's record, back in the live tree over
		// the marker its head binds. Arm 2: an older record of a conflict
		// still open, in the live tree over the newer one its head binds.
		// Neither is a write: the commit of another path carries the head's
		// own record or marker, and doc's frontier is untouched.
		w := newPfWire(ctx, client, "pfleftover")
		f, out, ok := w.fork("doc", 3)
		if !ok {
			return out
		}
		m, err := w.merge(f.writes[0], f.writes[1])
		if err != nil {
			return FailCheck("rig: the sync merge: " + err.Error())
		}
		mv, err := w.entry(m.Version)
		if err != nil {
			return FailCheck("read the merge: " + err.Error())
		}
		shown, _, err := w.at(mv.Root, "doc")
		if err != nil {
			return FailCheck("read doc: " + err.Error())
		}
		oldHash, out, ok := w.mustRecordHash(mv.Root, "doc")
		if !ok {
			return out
		}
		old, err := w.get(mv.Root, oldHash)
		if err != nil {
			return FailCheck("fetch the record: " + err.Error())
		}
		ze := pfEnt("doc-from-the-conflict")
		z, err := w.commitAt(m.Version, map[string]entity.Entity{"doc": ze}, nil)
		if err != nil {
			return FailCheck("rig: a write to doc from the conflict: " + err.Error())
		}

		// Arm 1.
		x, err := w.commitAt(m.Version, nil, []string{".conflicts/doc"})
		if err != nil {
			return FailCheck("rig: accept (remove .conflicts/doc, commit): " + err.Error())
		}
		y, err := w.commitAt(x, map[string]entity.Entity{".conflicts/doc": old, "other": pfEnt("other")}, nil)
		if err != nil {
			return FailCheck("rig: a commit of another path over the accept, the old record in the live tree: " + err.Error())
		}
		yv, err := w.entry(y)
		if err != nil {
			return FailCheck("read the commit: " + err.Error())
		}
		if msg := w.wantMarker(yv.Root, ".conflicts/doc", "the commit over a leftover record"); msg != "" {
			return FailCheck("arm 1: " + msg + " (§11.2: a record present in the live tree is in no version; §15.2: a writing version carries the marker its base binds)")
		}
		if got, _, err := w.at(yv.Root, "doc"); err != nil || got != shown {
			return FailCheck(fmt.Sprintf("arm 1: the commit over a leftover record binds doc %s, want what the accept kept, %s", got, shown))
		}
		g, err := w.merge(y, z)
		if err != nil {
			return FailCheck("arm 1: the write from the conflict going in: " + err.Error())
		}
		if !slices.Contains(g.Conflicts, "doc") {
			return FailCheck(fmt.Sprintf("arm 1: the write from the conflict went in with conflicts %v: doc is not open between the accept and the write", g.Conflicts))
		}
		gv, err := w.entry(g.Version)
		if err != nil {
			return FailCheck("read the merge: " + err.Error())
		}
		gr, out, ok := w.mustRecord(gv.Root, "doc")
		if !ok {
			return out
		}
		if msg := gr.names([]hash.Hash{x, z}, []hash.Hash{shown, ze.ContentHash}); msg != "" {
			return FailCheck("arm 1: " + msg + " — want the accept and the write from the conflict (doc's real frontier)")
		}

		// Arm 2.
		m2, err := w.merge(m.Version, f.writes[2])
		if err != nil {
			return FailCheck("rig: the third write going in: " + err.Error())
		}
		m2v, err := w.entry(m2.Version)
		if err != nil {
			return FailCheck("read the second merge: " + err.Error())
		}
		newHash, out, ok := w.mustRecordHash(m2v.Root, "doc")
		if !ok {
			return out
		}
		if newHash == oldHash {
			return FailCheck("rig: the record naming three writes has the bytes of the one naming two")
		}
		shown2, _, err := w.at(m2v.Root, "doc")
		if err != nil {
			return FailCheck("read doc: " + err.Error())
		}
		y2, err := w.commitAt(m2.Version, map[string]entity.Entity{".conflicts/doc": old, "other": pfEnt("other-2")}, nil)
		if err != nil {
			return FailCheck("rig: a commit of another path over the open conflict, an older record in the live tree: " + err.Error())
		}
		y2v, err := w.entry(y2)
		if err != nil {
			return FailCheck("read the commit: " + err.Error())
		}
		if h, bound, err := w.at(y2v.Root, ".conflicts/doc"); err != nil || !bound || h != newHash {
			return FailCheck(fmt.Sprintf("arm 2: the commit over an older record binds %s at .conflicts/doc (bound %v, err %v), want its head's record %s (§11.2: the leftover is no write; §12.3: a writing version's records are its base state's — a dropped record is an accept nobody made)", h, bound, err, newHash))
		}
		if got, _, err := w.at(y2v.Root, "doc"); err != nil || got != shown2 {
			return FailCheck(fmt.Sprintf("arm 2: the commit over an older record binds doc %s, want what its head shows, %s", got, shown2))
		}
		g2, err := w.merge(y2, z)
		if err != nil {
			return FailCheck("arm 2: the write from the conflict going in: " + err.Error())
		}
		if !slices.Contains(g2.Conflicts, "doc") {
			return FailCheck(fmt.Sprintf("arm 2: the write from the first conflict went in with conflicts %v: the third write it never saw is not open against it", g2.Conflicts))
		}
		g2v, err := w.entry(g2.Version)
		if err != nil {
			return FailCheck("read the merge: " + err.Error())
		}
		g2r, out, ok := w.mustRecord(g2v.Root, "doc")
		if !ok {
			return out
		}
		if msg := g2r.names([]hash.Hash{f.writes[2], z}, []hash.Hash{f.ents[2], ze.ContentHash}); msg != "" {
			return FailCheck("arm 2: " + msg + " — want the third write and the write from the first conflict (doc's real frontier)")
		}
		return PassCheck("a record left in the live tree is no write: over a marker and over a newer record, the commit carries its head's and doc's frontier is untouched")
	})

	r.Run("rev_pf_accept_closes_where_it_goes_in", func() CheckOutcome {
		w := newPfWire(ctx, client, "pfacceptin")
		f, out, ok := w.fork("doc", 2)
		if !ok {
			return out
		}
		m, err := w.merge(f.writes[0], f.writes[1])
		if err != nil {
			return FailCheck("rig: the sync merge: " + err.Error())
		}
		mv, err := w.entry(m.Version)
		if err != nil {
			return FailCheck("read the merge: " + err.Error())
		}
		shown, _, err := w.at(mv.Root, "doc")
		if err != nil {
			return FailCheck("read doc: " + err.Error())
		}
		if _, out, ok := w.mustRecordHash(mv.Root, "doc"); !ok {
			return out
		}
		x, err := w.commitAt(m.Version, nil, []string{".conflicts/doc"})
		if err != nil {
			return FailCheck("rig: accept (remove .conflicts/doc, commit): " + err.Error())
		}
		o, err := w.commitAt(m.Version, map[string]entity.Entity{"other": pfEnt("elsewhere")}, nil)
		if err != nil {
			return FailCheck("rig: a commit elsewhere on the open conflict: " + err.Error())
		}
		for _, side := range []struct {
			name          string
			local, remote hash.Hash
		}{{"the accept into the open head", o, x}, {"the open head into the accept", x, o}} {
			g, err := w.merge(side.local, side.remote)
			if err != nil {
				return FailCheck(side.name + ": " + err.Error())
			}
			if slices.Contains(g.Conflicts, "doc") {
				return FailCheck(fmt.Sprintf("%s answered conflicts %v: the accept did not close doc where it went in", side.name, g.Conflicts))
			}
			if g.Version.IsZero() {
				return FailCheck(fmt.Sprintf("%s answered %s and named no version: the two heads diverge", side.name, g.Status))
			}
			gv, err := w.entry(g.Version)
			if err != nil {
				return FailCheck("read the merge: " + err.Error())
			}
			if got, _, err := w.at(gv.Root, "doc"); err != nil || got != shown {
				return FailCheck(fmt.Sprintf("%s binds doc %s, want what was shown and accepted, %s", side.name, got, shown))
			}
			if h, bound, err := w.at(gv.Root, ".conflicts/doc"); err != nil || (bound && !pfIsMarker(h)) {
				return FailCheck(fmt.Sprintf("%s still binds a record at .conflicts/doc (%s, err %v): the accept did not close the conflict", side.name, h, err))
			}
		}
		return PassCheck("the accept closes doc where it goes in, in either order: what was shown is bound and no record remains")
	})

	runRevisionPerFileD10(ctx, client, r)
	runRevisionPerFileD11(ctx, client, r)
	runRevisionPerFileD12(ctx, client, r)
	runRevisionPerFileRev40(ctx, client, r)
	runRevisionPerFileAskedWord(ctx, client, r)
	r.Run(rowPfOwnWhichConfig, func() CheckOutcome { return revPfOwnWhichConfig(ctx, client) })

	return r.Results()
}

// wantWord merges remote into local (dry or written) and compares the word
// and the paths named; "" where both match.
func (w *pfWire) wantWord(local, remote hash.Hash, dry bool, word string, named []string) string {
	p := types.RevisionMergeParamsData{Prefix: w.prefix, RemoteVersion: remote}
	if dry {
		p.DryRun = &dry
	}
	m, err := w.mergeParams(local, p)
	if err != nil {
		return err.Error()
	}
	got := slices.Clone(m.Conflicts)
	slices.Sort(got)
	if m.Status != word || !slices.Equal(got, named) {
		return fmt.Sprintf("answered %s %v, want %s %v", m.Status, m.Conflicts, word, named)
	}
	return ""
}

// ---- the wire rig ----

type pfWire struct {
	ctx    context.Context
	c      *PeerClient
	prefix string
}

func newPfWire(ctx context.Context, c *PeerClient, suffix string) *pfWire {
	return &pfWire{ctx: ctx, c: c, prefix: revisionTestPrefix(suffix)}
}

func pfEnt(content string) entity.Entity {
	return mustCreateEntity("test/revision-perfile-doc", map[string]string{"content": content})
}

func pfSorted(vs []hash.Hash) []hash.Hash {
	return tree.SortedParents(slices.Clone(vs))
}

// pfIsMarker reports whether h is the canonical deletion marker in h's own
// format.
func pfIsMarker(h hash.Hash) bool {
	m, err := types.DeletionMarkerHashForFormat(h.Algorithm)
	return err == nil && h == m
}

// commitAt checks out parent (none: the prefix as it stands, for a first
// commit), writes set, removes del, and commits: the version it made.
func (w *pfWire) commitAt(parent hash.Hash, set map[string]entity.Entity, del []string) (hash.Hash, error) {
	if !parent.IsZero() {
		resp, err := checkoutKeeping(w.ctx, w.c, types.RevisionCheckoutParamsData{Prefix: w.prefix, Version: parent})
		if err != nil {
			return hash.Hash{}, err
		}
		if resp.Status != 200 {
			return hash.Hash{}, fmt.Errorf("checkout %s answered %d %s", parent, resp.Status, revisionErrorCode(resp))
		}
	}
	for _, k := range slices.Sorted(func(yield func(string) bool) {
		for k := range set {
			if !yield(k) {
				return
			}
		}
	}) {
		if _, err := w.c.TreePut(w.ctx, w.prefix+k, set[k]); err != nil {
			return hash.Hash{}, fmt.Errorf("put %s: %w", k, err)
		}
	}
	for _, k := range del {
		if _, err := w.c.TreeRemove(w.ctx, w.prefix+k); err != nil {
			return hash.Hash{}, fmt.Errorf("remove %s: %w", k, err)
		}
	}
	resp, err := w.c.RevisionExecute(w.ctx, "commit", types.RevisionCommitParamsData{Prefix: w.prefix})
	if err != nil {
		return hash.Hash{}, err
	}
	if resp.Status != 200 {
		return hash.Hash{}, fmt.Errorf("commit answered %d %s", resp.Status, revisionErrorCode(resp))
	}
	var cr types.RevisionCommitResultData
	if _, err := decodeRevisionResult(resp, &cr); err != nil {
		return hash.Hash{}, err
	}
	if cr.Version.IsZero() {
		return hash.Hash{}, errors.New("commit named no version")
	}
	return cr.Version, nil
}

// merge checks out local and goes in to remote with no per-call strategy (a
// sync merge, §3). An answer that names no version (already ahead or in
// sync) is returned with Version zero.
func (w *pfWire) merge(local, remote hash.Hash) (types.RevisionMergeResultData, error) {
	return w.mergeParams(local, types.RevisionMergeParamsData{Prefix: w.prefix, RemoteVersion: remote})
}

// mergeParams checks out local, then merges with p.
func (w *pfWire) mergeParams(local hash.Hash, p types.RevisionMergeParamsData) (types.RevisionMergeResultData, error) {
	var out types.RevisionMergeResultData
	resp, err := checkoutKeeping(w.ctx, w.c, types.RevisionCheckoutParamsData{Prefix: w.prefix, Version: local})
	if err != nil {
		return out, err
	}
	if resp.Status != 200 {
		return out, fmt.Errorf("checkout %s answered %d %s", local, resp.Status, revisionErrorCode(resp))
	}
	resp, err = w.c.RevisionExecute(w.ctx, "merge", p)
	if err != nil {
		return out, err
	}
	if resp.Status != 200 {
		return out, fmt.Errorf("merge %s into %s answered %d %s", p.RemoteVersion, local, resp.Status, revisionErrorCode(resp))
	}
	_, err = decodeRevisionResult(resp, &out)
	return out, err
}

// mergeAll goes in to each of rest in turn from first: the version it ends on.
func (w *pfWire) mergeAll(first hash.Hash, rest ...hash.Hash) (hash.Hash, error) {
	cur := first
	for _, r := range rest {
		m, err := w.merge(cur, r)
		if err != nil {
			return hash.Hash{}, err
		}
		if m.Version.IsZero() {
			return hash.Hash{}, fmt.Errorf("going in to %s from %s named no version", r, cur)
		}
		cur = m.Version
	}
	return cur, nil
}

// entry reads version v's entry through log (start_at v), bound to its key.
func (w *pfWire) entry(v hash.Hash) (types.RevisionEntryData, error) {
	one := uint64(1)
	resp, err := w.c.RevisionExecute(w.ctx, "log", types.RevisionLogParamsData{Prefix: w.prefix, StartAt: v, Limit: &one})
	if err != nil {
		return types.RevisionEntryData{}, err
	}
	if resp.Status != 200 {
		return types.RevisionEntryData{}, fmt.Errorf("log start_at %s answered %d %s", v, resp.Status, revisionErrorCode(resp))
	}
	var res entity.Entity
	if err := ecf.Decode(resp.Result, &res); err != nil {
		return types.RevisionEntryData{}, err
	}
	_, inc, err := unwrapResultEnvelope(res)
	if err != nil {
		return types.RevisionEntryData{}, err
	}
	if err := entity.VerifyIncludedKeyBinding(inc); err != nil {
		return types.RevisionEntryData{}, fmt.Errorf("log's included: %w", err)
	}
	e, ok := inc[v]
	if !ok {
		return types.RevisionEntryData{}, fmt.Errorf("log start_at %s did not include the version's entry", v)
	}
	return types.RevisionEntryDataFromEntity(e)
}

// at reads the binding at path in the tree rooted at root, through
// fetch-entities. A read that fails is an error, never "unbound".
func (w *pfWire) at(root hash.Hash, path string) (hash.Hash, bool, error) {
	s := &pfFetchStore{w: w, snap: root, got: map[hash.Hash]entity.Entity{}}
	h, found, err := tree.TrieGet(s, root, path)
	if s.err != nil {
		return hash.Hash{}, false, s.err
	}
	if err != nil {
		return hash.Hash{}, false, err
	}
	return h, found, nil
}

// get fetches one entity of the tree rooted at root.
func (w *pfWire) get(root, h hash.Hash) (entity.Entity, error) {
	s := &pfFetchStore{w: w, snap: root, got: map[hash.Hash]entity.Entity{}}
	e, ok := s.Get(h)
	if !ok {
		if s.err != nil {
			return entity.Entity{}, s.err
		}
		return entity.Entity{}, fmt.Errorf("%s not found", h)
	}
	return e, nil
}

// wantMarker is "" when root binds the deletion marker at path.
func (w *pfWire) wantMarker(root hash.Hash, path, who string) string {
	h, bound, err := w.at(root, path)
	if err != nil {
		return fmt.Sprintf("read %s in %s: %s", path, who, err)
	}
	if !bound {
		return fmt.Sprintf("%s binds nothing at %s, want the deletion marker", who, path)
	}
	if !pfIsMarker(h) {
		return fmt.Sprintf("%s binds %s at %s, want the deletion marker", who, h, path)
	}
	return ""
}

// mustRecordHash reads the record bound at .conflicts/{p}: its hash.
func (w *pfWire) mustRecordHash(root hash.Hash, p string) (hash.Hash, CheckOutcome, bool) {
	h, bound, err := w.at(root, ".conflicts/"+p)
	if err != nil {
		return hash.Hash{}, FailCheck("read .conflicts/" + p + ": " + err.Error()), false
	}
	if !bound || pfIsMarker(h) {
		return hash.Hash{}, FailCheck(fmt.Sprintf("the version binds no record at .conflicts/%s (bound %v): the open conflict is not in the version (§4)", p, bound)), false
	}
	return h, CheckOutcome{}, true
}

// mustRecord reads and decodes the record at .conflicts/{p}.
func (w *pfWire) mustRecord(root hash.Hash, p string) (pfRecord, CheckOutcome, bool) {
	h, out, ok := w.mustRecordHash(root, p)
	if !ok {
		return pfRecord{}, out, false
	}
	e, err := w.get(root, h)
	if err != nil {
		return pfRecord{}, FailCheck("fetch the record: " + err.Error()), false
	}
	if e.Type != types.TypeRevisionConflict {
		return pfRecord{}, FailCheck(fmt.Sprintf(".conflicts/%s binds a %s, want %s", p, e.Type, types.TypeRevisionConflict)), false
	}
	var rec pfRecord
	if err := ecf.Decode(e.Data, &rec); err != nil {
		return pfRecord{}, FailCheck("decode the record: " + err.Error()), false
	}
	if rec.Path != p {
		return pfRecord{}, FailCheck(fmt.Sprintf("the record at .conflicts/%s names path %q", p, rec.Path)), false
	}
	return rec, CheckOutcome{}, true
}

// pfRecord is system/revision/conflict as per-file §4 shapes it (rust's
// PF-RECORD-SHAPE interim, go's shape; arch has not given it a descriptor).
type pfRecord struct {
	Path     string `cbor:"path"`
	Frontier []struct {
		Version hash.Hash `cbor:"version"`
		Entity  hash.Hash `cbor:"entity,omitzero"`
	} `cbor:"frontier"`
	Shown hash.Hash `cbor:"shown,omitzero"`
}

// names is "" when the record's frontier is exactly versions, sorted by
// version, each with its entity (zero: a delete, no entity).
func (rec pfRecord) names(versions, ents []hash.Hash) string {
	want := map[hash.Hash]hash.Hash{}
	for i, v := range versions {
		want[v] = ents[i]
	}
	if len(rec.Frontier) != len(want) {
		return fmt.Sprintf("the record names %d frontier writes, want %d", len(rec.Frontier), len(want))
	}
	var got []hash.Hash
	for _, m := range rec.Frontier {
		e, ok := want[m.Version]
		if !ok {
			return fmt.Sprintf("the record names version %s, which is not a frontier write", m.Version)
		}
		if m.Entity != e {
			return fmt.Sprintf("the record gives version %s entity %s, want %s", m.Version, m.Entity, e)
		}
		got = append(got, m.Version)
	}
	if !slices.Equal(got, pfSorted(versions)) {
		return "the record's frontier is not sorted by version (§4)"
	}
	return ""
}

// pfFetchStore is a read-only store.ContentStore over fetch-entities, scoped
// to one snapshot. The first failed read is kept in err, so a caller can tell
// "could not read" from "not bound".
type pfFetchStore struct {
	w    *pfWire
	snap hash.Hash
	got  map[hash.Hash]entity.Entity
	err  error
}

func (s *pfFetchStore) Get(h hash.Hash) (entity.Entity, bool) {
	if e, ok := s.got[h]; ok {
		return e, true
	}
	if s.err != nil {
		return entity.Entity{}, false
	}
	resp, err := s.w.c.RevisionExecute(s.w.ctx, "fetch-entities", types.RevisionFetchEntitiesParamsData{
		Prefix: s.w.prefix, Snapshot: s.snap, Hashes: []hash.Hash{h},
	})
	if err != nil {
		s.err = fmt.Errorf("fetch-entities %s: %w", h, err)
		return entity.Entity{}, false
	}
	if resp.Status != 200 {
		s.err = fmt.Errorf("fetch-entities %s under %s answered %d %s", h, s.snap, resp.Status, revisionErrorCode(resp))
		return entity.Entity{}, false
	}
	var res entity.Entity
	if err := ecf.Decode(resp.Result, &res); err != nil {
		s.err = err
		return entity.Entity{}, false
	}
	_, inc, err := unwrapResultEnvelope(res)
	if err != nil {
		s.err = err
		return entity.Entity{}, false
	}
	if err := entity.VerifyIncludedKeyBinding(inc); err != nil {
		s.err = fmt.Errorf("fetch-entities' included: %w", err)
		return entity.Entity{}, false
	}
	e, ok := inc[h]
	if !ok {
		s.err = fmt.Errorf("fetch-entities under %s did not return %s, an entity of that tree", s.snap, h)
		return entity.Entity{}, false
	}
	s.got[h] = e
	return e, true
}

func (s *pfFetchStore) Put(entity.Entity) (hash.Hash, error) {
	return hash.Hash{}, errors.New("pfFetchStore is read-only")
}
func (s *pfFetchStore) Has(h hash.Hash) bool  { _, ok := s.Get(h); return ok }
func (s *pfFetchStore) Remove(hash.Hash) bool { return false }
func (s *pfFetchStore) Len() int              { return len(s.got) }

// pfFork is a base version binding path and `stable`, and n writes of path
// off it, each a different entity.
type pfFork struct {
	base   hash.Hash
	writes []hash.Hash
	ents   []hash.Hash
}

func (w *pfWire) fork(path string, n int) (pfFork, CheckOutcome, bool) {
	var f pfFork
	var err error
	f.base, err = w.commitAt(hash.Hash{}, map[string]entity.Entity{path: pfEnt("base"), "stable": pfEnt("stable")}, nil)
	if err != nil {
		return f, FailCheck("rig: base: " + err.Error()), false
	}
	for i := range n {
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

type pfDelEdit struct {
	w         *pfWire
	del, edit hash.Hash
	editEnt   hash.Hash
	merged    types.RevisionMergeResultData
	root      hash.Hash
}

// mergeWith is merge with a per-call strategy: a merge a person asks for (§5).
func (w *pfWire) mergeWith(local, remote hash.Hash, strategy string) (types.RevisionMergeResultData, error) {
	return w.mergeParams(local, types.RevisionMergeParamsData{Prefix: w.prefix, RemoteVersion: remote, Strategy: strategy})
}
