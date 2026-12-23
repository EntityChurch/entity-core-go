package validate

import (
	"context"
	"fmt"
	"strings"
	"time"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Rows of per-file DRAFT 12 (§20): `commit (records)`, the last fold
// condition (§20.3, rust R-19a-1), and §20.2's auto-version that keeps
// nothing in step. A commit moves the live tree's records with its head,
// under its caller's capability, refused whole when the caller may not put
// one; auto-version binds nothing under .conflicts/.

const (
	rowPfCommitMovesRecords   = "rev_pf_commit_moves_the_live_records"
	rowPfCommitRecordsRefused = "rev_pf_commit_records_refused_whole"
	rowPfAutoVersionNoRecords = "rev_pf_auto_version_keeps_nothing_in_step"
	rowPfAskedEndsCopies      = "rev_pf_asked_merge_ends_kept_copies"

	refPfCommitMovesRecords   = "EXTENSION-REVISION 4.0 §9.5 (commit (records)), §4.4.1 (Keeping the live tree in step; no §11.2a row; folded from " + pfDraft10 + " §11.2), §12.3, §15.2 (REV-COMMIT-MOVES-THE-LIVE-RECORDS): after a sync merge leaves doc open, four arms of a commit, each read in the version and the live tree — a write at doc: the version binds the marker at .conflicts/doc and the live tree binds no record there; under keep-both, an edit of the kept copy: the same, and the edited copy still bound; an older record put over the newer one the head binds, with another path written: the live tree binds the head's record again; a record at .conflicts/stray the head never bound: unbound. Red when a commit leaves the live tree's records as they were, or keeps one with other bytes"
	refPfCommitRecordsRefused = "EXTENSION-REVISION 4.0 §9.5 (commit (records), caller capability: \"If any path is denied, the entire operation MUST fail — no partial writes\"), §11.2a (REV-COMMIT-KEEPS-RECORDS-IN-STEP, the refusal arm; folded from " + pfDraft10 + " §11.2): after a sync merge leaves doc open and doc is written, a caller holding commit on the prefix, get on every path and put on none of it commits: 403 capability_denied, the head unmoved, the record still bound in the live tree. Control: once the record is gone, the same caller's commit of another path answers 200. Red when the commit binds or skips a record its caller may not put"
	refPfAutoVersionNoRecords = "EXTENSION-REVISION 4.0 §2.2 (Keeping the live tree in step), §6.1, §6.2, §9.5 (commit (records)) (REV-AUTO-VERSION-KEEPS-NOTHING-IN-STEP; REV-COMMIT-KEEPS-RECORDS-IN-STEP, the dedup and refusal arms): three arms, each with doc open and auto_version on, where a write at doc moves the head to a version that binds the marker at .conflicts/doc and the live tree still binds the record — with auto_version off, the next commit, which moves the head, unbinds it; with it on, a commit finds the head already there (§6.2) and still unbinds it; and on that dedup road a caller who may not put the record is refused whole, 403 capability_denied, head unmoved and the record bound. Red when auto-version keeps the live tree's records in step, when a dedup commit leaves them, or when it binds one its caller may not put"
)

const refPfAskedEndsCopies = "EXTENSION-REVISION 4.0 §4.4.4 (an asked merge ends what it closes; py P-19a-2; no §11.2a row; folded from " + pfDraft10 + " §5, §11.3, §16.4): under keep-both, two writes to doc go in by a sync merge, leaving doc open with one kept copy; a merge of the same two asked for with source-wins binds the remote's write and the marker at .conflicts/doc, and the kept copy is unbound in the version (never the marker) and in the live tree. Red when an asked merge binds the marker at a decided unit's copies"

func declareRevisionPerFileD12(r *CheckRunner) {
	r.Declare(rowPfCommitMovesRecords, refPfCommitMovesRecords)
	r.Declare(rowPfCommitRecordsRefused, refPfCommitRecordsRefused)
	r.Declare(rowPfAutoVersionNoRecords, refPfAutoVersionNoRecords)
	r.Declare(rowPfAskedEndsCopies, refPfAskedEndsCopies)
	r.Declare(rowPfMergeNothingIn, refPfMergeNothingIn)
}

func runRevisionPerFileD12(ctx context.Context, client *PeerClient, r *CheckRunner) {
	r.Run(rowPfCommitMovesRecords, func() CheckOutcome {
		var failed []string
		for _, arm := range []struct {
			name string
			run  func(context.Context, *PeerClient) string
		}{
			{"a write at doc", w12CommitWritesDoc},
			{"an edit of the kept copy", w12CommitEditsCopy},
			{"an older record over the head's, and a stray one", w12CommitLeftovers},
		} {
			// Every arm runs on its own prefix, and each failure is named,
			// so a mutation shows which arms it turns red.
			if msg := arm.run(ctx, client); msg != "" {
				failed = append(failed, arm.name+": "+msg)
			}
		}
		if len(failed) > 0 {
			return FailCheck(fmt.Sprintf("%d of 3 arms: %s (%s)", len(failed), strings.Join(failed, "; "), refPfCommitMovesRecords))
		}
		return PassCheck("a commit moves the live tree's records with its head: a written unit's record unbound (at doc, and at an edited kept copy, which stays bound), an older record replaced by the head's, a stray record unbound")
	})

	r.Run(rowPfCommitRecordsRefused, func() CheckOutcome {
		if msg := w12CommitRefused(ctx, client); msg != "" {
			return FailCheck(fmt.Sprintf("%s (%s)", msg, refPfCommitRecordsRefused))
		}
		return PassCheck("a commit whose caller may not put the record it moves answers 403 capability_denied, head unmoved and the record still bound; with no record to move, the same caller commits")
	})

	r.Run(rowPfAskedEndsCopies, func() CheckOutcome {
		if msg := w12AskedEndsCopies(ctx, client); msg != "" {
			return FailCheck(fmt.Sprintf("%s (%s)", msg, refPfAskedEndsCopies))
		}
		return PassCheck("source-wins over a keep-both unit binds the remote's write and the marker at .conflicts/doc, and unbinds the kept copy in the version and the live tree")
	})

	r.Run(rowPfAutoVersionNoRecords, func() CheckOutcome {
		if msg := w12AutoVersion(ctx, client); msg != "" {
			return FailCheck(fmt.Sprintf("%s (%s)", msg, refPfAutoVersionNoRecords))
		}
		return PassCheck("auto-version's version binds the marker at .conflicts/doc and leaves the live record bound; the next commit unbinds it, whether it moves the head or finds it already there, and on the dedup road a caller who may not put the record is refused whole")
	})

	runPfMergeNothingIn(ctx, client, r)
}

// w12Open forks doc in two and goes in by a sync merge, leaving doc open:
// the merge's version and the record the live tree holds at .conflicts/doc.
func w12Open(w *pfWire, n int, rule string) (pfFork, hash.Hash, hash.Hash, string) {
	var f pfFork
	var out CheckOutcome
	var ok bool
	if rule == "" {
		f, out, ok = w.fork("doc", n)
	} else {
		f, out, ok = w.forkWithRule("doc", rule)
	}
	if !ok {
		return f, hash.Hash{}, hash.Hash{}, out.message
	}
	m, err := w.merge(f.writes[0], f.writes[1])
	if err != nil {
		return f, hash.Hash{}, hash.Hash{}, "rig: the sync merge: " + err.Error()
	}
	if m.Version.IsZero() {
		return f, hash.Hash{}, hash.Hash{}, fmt.Sprintf("rig: the sync merge answered %s with no version", m.Status)
	}
	rec, bound, err := treeBoundAt(w.ctx, w.c, w.prefix+".conflicts/doc")
	if err != nil || !bound {
		return f, hash.Hash{}, hash.Hash{}, fmt.Sprintf("rig: the sync merge left no record at .conflicts/doc in the live tree (bound %v, %v)", bound, err)
	}
	return f, m.Version, rec, ""
}

// w12NoLiveRecord is "" when the live tree binds nothing at .conflicts/{p}.
func (w *pfWire) w12NoLiveRecord(p, after string) string {
	h, bound, err := treeBoundAt(w.ctx, w.c, w.prefix+".conflicts/"+p)
	if err != nil {
		return "read the live tree's .conflicts/" + p + ": " + err.Error()
	}
	if bound {
		return fmt.Sprintf("after %s the live tree still binds %s at .conflicts/%s, which the head binds no record at: the live tree's records move with the head (§11.2)", after, h, p)
	}
	return ""
}

func w12CommitWritesDoc(ctx context.Context, client *PeerClient) string {
	w := newPfWire(ctx, client, "pfcrdoc")
	if _, _, _, msg := w12Open(w, 2, ""); msg != "" {
		return msg
	}
	edit := pfEnt("a person's write at doc")
	v, err := w.commitAt(hash.Hash{}, map[string]entity.Entity{"doc": edit}, nil)
	if err != nil {
		return "the commit: " + err.Error()
	}
	ve, err := w.entry(v)
	if err != nil {
		return "read the commit's version: " + err.Error()
	}
	if got, _, _ := w.at(ve.Root, "doc"); got != edit.ContentHash {
		return fmt.Sprintf("the version binds %s at doc, want the write %s", got, edit.ContentHash)
	}
	if msg := w.wantMarker(ve.Root, ".conflicts/doc", "a commit that writes doc"); msg != "" {
		return msg
	}
	return w.w12NoLiveRecord("doc", "a commit that writes doc")
}

func w12CommitEditsCopy(ctx context.Context, client *PeerClient) string {
	w := newPfWire(ctx, client, "pfcrcopy")
	if _, _, _, msg := w12Open(w, 2, "keep-both"); msg != "" {
		return msg
	}
	copies, err := keptCopies(ctx, client, w.prefix)
	if err != nil || len(copies) != 1 {
		return fmt.Sprintf("rig: keep-both kept %d copies (%v), want 1", len(copies), err)
	}
	var copyName string
	for k := range copies {
		copyName = k
	}
	edit := pfEnt("a person's edit of the kept copy")
	v, err := w.commitAt(hash.Hash{}, map[string]entity.Entity{copyName: edit}, nil)
	if err != nil {
		return "the commit: " + err.Error()
	}
	ve, err := w.entry(v)
	if err != nil {
		return "read the commit's version: " + err.Error()
	}
	if msg := w.wantMarker(ve.Root, ".conflicts/doc", "a commit that writes the kept copy (§2.1: it writes the unit)"); msg != "" {
		return msg
	}
	if got, _, _ := w.at(ve.Root, copyName); got != edit.ContentHash {
		return fmt.Sprintf("the version binds %s at %s, want the edit %s", got, copyName, edit.ContentHash)
	}
	if msg := w.w12NoLiveRecord("doc", "a commit that writes the kept copy"); msg != "" {
		return msg
	}
	if got, bound, err := treeBoundAt(ctx, client, w.prefix+copyName); err != nil || !bound || got != edit.ContentHash {
		return fmt.Sprintf("the live tree binds %s at %s (bound %v, %v), want the edit %s still bound: an edited copy is a person's write and stands", got, copyName, bound, err, edit.ContentHash)
	}
	return ""
}

func w12CommitLeftovers(ctx context.Context, client *PeerClient) string {
	w := newPfWire(ctx, client, "pfcrleft")
	f, m1, oldRec, msg := w12Open(w, 3, "")
	if msg != "" {
		return msg
	}
	m1v, err := w.entry(m1)
	if err != nil {
		return "read the first merge: " + err.Error()
	}
	old, err := w.get(m1v.Root, oldRec)
	if err != nil {
		return "rig: fetch the first record: " + err.Error()
	}
	m2, err := w.merge(m1, f.writes[2])
	if err != nil {
		return "rig: the third write going in: " + err.Error()
	}
	m2v, err := w.entry(m2.Version)
	if err != nil {
		return "read the second merge: " + err.Error()
	}
	newRec, out, ok := w.mustRecordHash(m2v.Root, "doc")
	if !ok {
		return out.message
	}
	if newRec == oldRec {
		return "rig: the record naming three writes has the bytes of the one naming two"
	}
	v, err := w.commitAt(hash.Hash{}, map[string]entity.Entity{
		".conflicts/doc":   old,
		".conflicts/stray": old,
		"other":            pfEnt("another path"),
	}, nil)
	if err != nil {
		return "the commit over two leftovers: " + err.Error()
	}
	ve, err := w.entry(v)
	if err != nil {
		return "read the commit's version: " + err.Error()
	}
	if got, _, _ := w.at(ve.Root, ".conflicts/doc"); got != newRec {
		return fmt.Sprintf("the version binds %s at .conflicts/doc, want its head's record %s (§12.3)", got, newRec)
	}
	got, bound, err := treeBoundAt(ctx, client, w.prefix+".conflicts/doc")
	if err != nil {
		return "read the live tree's .conflicts/doc: " + err.Error()
	}
	if !bound || got != newRec {
		return fmt.Sprintf("after the commit the live tree binds %s at .conflicts/doc (bound %v), want the head's record %s: a live record the version binds with other bytes is replaced (§11.2, §12.3)", got, bound, newRec)
	}
	if h, b, _ := w.at(ve.Root, ".conflicts/stray"); b && !pfIsMarker(h) {
		return fmt.Sprintf("the version binds %s at .conflicts/stray, a record its base never bound (§11.2: a present record is in no version)", h)
	}
	return w.w12NoLiveRecord("stray", "a commit over a record its head never bound")
}

func w12CommitRefused(ctx context.Context, client *PeerClient) string {
	w := newPfWire(ctx, client, "pfcrdeny")
	_, m, rec, msg := w12Open(w, 2, "")
	if msg != "" {
		return msg
	}
	if _, err := w.c.TreePut(ctx, w.prefix+"doc", pfEnt("a write at doc")); err != nil {
		return "rig: put doc: " + err.Error()
	}
	st, code, err := w.w12CommitNoPut()
	if err != nil {
		return "the narrow commit: " + err.Error()
	}
	if st != 403 || code != "capability_denied" {
		return fmt.Sprintf("a commit whose caller may not put .conflicts/doc answered %d %s, want 403 capability_denied", st, code)
	}
	if h, err := revHead(ctx, client, w.prefix); err != nil || h != m {
		return fmt.Sprintf("the refused commit moved head to %s (%v), want it at the merge %s: no partial writes", h, err, m)
	}
	if got, bound, err := treeBoundAt(ctx, client, w.prefix+".conflicts/doc"); err != nil || !bound || got != rec {
		return fmt.Sprintf("after the refused commit the live tree binds %s at .conflicts/doc (bound %v, %v), want the record %s still bound", got, bound, err, rec)
	}
	// Control: the full caller's commit moves the record; after it, the
	// narrow caller's commit of another path moves none, and answers 200.
	if _, err := w.commitAt(hash.Hash{}, nil, nil); err != nil {
		return "control: the full caller's commit: " + err.Error()
	}
	if msg := w.w12NoLiveRecord("doc", "the full caller's commit"); msg != "" {
		return "control: " + msg
	}
	before, err := revHead(ctx, client, w.prefix)
	if err != nil {
		return "control: read head: " + err.Error()
	}
	if _, err := w.c.TreePut(ctx, w.prefix+"other", pfEnt("another path")); err != nil {
		return "control: put other: " + err.Error()
	}
	st, code, err = w.w12CommitNoPut()
	if err != nil {
		return "control: the narrow commit: " + err.Error()
	}
	if st != 200 {
		return fmt.Sprintf("control: with no record to move, the narrow caller's commit answered %d %s, want 200: the refusal above is not attributable to the record", st, code)
	}
	if h, err := revHead(ctx, client, w.prefix); err != nil || h == before {
		return fmt.Sprintf("control: the narrow caller's 200 commit left head at %s (%v)", h, err)
	}
	return ""
}

// w12CommitNoPut commits the prefix under a capability holding commit on it,
// get on every path, and put on none of the prefix.
func (w *pfWire) w12CommitNoPut() (uint, string, error) {
	abs := "/" + string(w.c.RemotePeerID()) + "/" + w.prefix
	capEnt, capSig, err := w.c.CreateDispatchCapabilityWithGrants([]types.GrantEntry{
		{
			Handlers:   types.CapabilityScope{Include: []string{"system/revision"}},
			Resources:  types.CapabilityScope{Include: []string{abs, abs + "*"}},
			Operations: types.CapabilityScope{Include: []string{"commit"}},
		},
		{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
		},
		{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{abs[:len(abs)-1] + "-elsewhere/*"}},
			Operations: types.CapabilityScope{Include: []string{"put"}},
		},
	})
	if err != nil {
		return 0, "", fmt.Errorf("rig: the narrow capability: %w", err)
	}
	params, err := types.RevisionCommitParamsData{Prefix: w.prefix}.ToEntity()
	if err != nil {
		return 0, "", err
	}
	env, _, err := w.c.SendExecuteWithCap(w.ctx, fmt.Sprintf("entity://%s/system/revision", w.c.RemotePeerID()), "commit",
		params, &types.ResourceTarget{Targets: []string{w.prefix}}, capEnt, capSig, nil)
	if err != nil {
		return 0, "", err
	}
	resp, err := types.ExecuteResponseDataFromEntity(env.Root)
	if err != nil {
		return 0, "", fmt.Errorf("decode the response: %w", err)
	}
	return resp.Status, revisionErrorCode(resp), nil
}

// w12AutoVersion runs the row's three arms, each at a fresh prefix with
// auto_version on, and names every arm that fails.
func w12AutoVersion(ctx context.Context, client *PeerClient) string {
	var failed []string
	for _, arm := range []struct {
		name, prefix string
		off          bool // auto_version off before next
		next         func(context.Context, *PeerClient, *pfWire, hash.Hash) string
	}{
		{"the next commit moves the head", "pfcrauto", true, w12AVNextMoves},
		{"the next commit is a dedup", "pfcrautodedup", false, w12AVNextDedups},
		{"a dedup commit refused whole", "pfcrautodeny", false, w12AVDedupRefused},
	} {
		if msg := w12AutoVersionArm(ctx, client, arm.prefix, arm.off, arm.next); msg != "" {
			failed = append(failed, arm.name+": "+msg)
		}
	}
	if len(failed) > 0 {
		return fmt.Sprintf("%d of 3 arms: %s", len(failed), strings.Join(failed, "; "))
	}
	return ""
}

// w12AutoVersionArm opens doc, turns auto_version on, writes doc, and hands
// the live record to next, with auto_version turned off first when off. The
// config is deleted once, before the arm ends, and a failed delete fails the
// arm: a config left armed on the peer decides later rows (the kb-all leak).
func w12AutoVersionArm(ctx context.Context, client *PeerClient, prefix string, off bool, next func(context.Context, *PeerClient, *pfWire, hash.Hash) string) string {
	w := newPfWire(ctx, client, prefix)
	_, m, rec, msg := w12Open(w, 2, "")
	if msg != "" {
		return msg
	}
	if err := writeRevisionConfig(ctx, client, w.prefix, true, nil); err != nil {
		return "rig: auto_version on: " + err.Error()
	}
	msg = w12AutoVersionOn(ctx, client, w, m, rec)
	if msg != "" || off {
		if out := kvDeleteConfigs(ctx, client, w.prefix); out != "" || msg != "" {
			return msg + out
		}
		return next(ctx, client, w, rec)
	}
	msg = next(ctx, client, w, rec)
	return msg + kvDeleteConfigs(ctx, client, w.prefix)
}

// w12AVNextMoves: with auto_version off, the next commit moves the head and
// unbinds the record.
func w12AVNextMoves(ctx context.Context, client *PeerClient, w *pfWire, _ hash.Hash) string {
	before, err := w12Settled(ctx, client, w.prefix)
	if err != nil {
		return "read head with auto_version off: " + err.Error()
	}
	v, err := w.commitAt(hash.Hash{}, map[string]entity.Entity{"other": pfEnt("another path, auto_version off")}, nil)
	if err != nil {
		return "the next commit: " + err.Error()
	}
	if v == before {
		return "rig: the next commit did not move the head"
	}
	return w.w12NoLiveRecord("doc", "the next commit that moves the head")
}

// w12AVNextDedups: with auto_version on, everything is versioned already, so
// a commit answers the head it finds (§6.2), and keeps the live tree in step
// with it (4.0 §2.2; arch -19-g A-19g-1).
func w12AVNextDedups(ctx context.Context, client *PeerClient, w *pfWire, _ hash.Hash) string {
	head, err := w12Settled(ctx, client, w.prefix)
	if err != nil {
		return "read head: " + err.Error()
	}
	v, err := w.commitAt(hash.Hash{}, nil, nil)
	if err != nil {
		return "the dedup commit: " + err.Error()
	}
	if v != head {
		return fmt.Sprintf("rig: the commit answered %s, not the head %s it found, so this arm is not the dedup road", v, head)
	}
	return w.w12NoLiveRecord("doc", "a commit that found the head already there")
}

// w12AVDedupRefused: on the dedup road a caller who may not put the record
// is refused whole, and nothing is written. Control: the full caller's dedup
// commit then unbinds it.
func w12AVDedupRefused(ctx context.Context, client *PeerClient, w *pfWire, rec hash.Hash) string {
	head, err := w12Settled(ctx, client, w.prefix)
	if err != nil {
		return "read head: " + err.Error()
	}
	st, code, err := w.w12CommitNoPut()
	if err != nil {
		return "the narrow commit: " + err.Error()
	}
	if st != 403 || code != "capability_denied" {
		return fmt.Sprintf("a dedup commit whose caller may not put .conflicts/doc answered %d %s, want 403 capability_denied: same act, same authority on both roads", st, code)
	}
	if h, err := revHead(ctx, client, w.prefix); err != nil || h != head {
		return fmt.Sprintf("the refused commit left head at %s (%v), want %s", h, err, head)
	}
	if got, bound, err := treeBoundAt(ctx, client, w.prefix+".conflicts/doc"); err != nil || !bound || got != rec {
		return fmt.Sprintf("after the refused dedup commit the live tree binds %s at .conflicts/doc (bound %v, %v), want the record %s still bound: refused whole writes nothing", got, bound, err, rec)
	}
	v, err := w.commitAt(hash.Hash{}, nil, nil)
	if err != nil {
		return "control: the full caller's dedup commit: " + err.Error()
	}
	if v != head {
		return fmt.Sprintf("control: rig: the full caller's commit answered %s, not the head %s", v, head)
	}
	if msg := w.w12NoLiveRecord("doc", "the full caller's dedup commit"); msg != "" {
		return "control: " + msg
	}
	return ""
}

// w12AutoVersionOn is "" when a write at doc, auto-versioned, moves the head
// to a version that writes doc and binds the marker at .conflicts/doc, and
// the live tree still binds the record rec.
func w12AutoVersionOn(ctx context.Context, client *PeerClient, w *pfWire, m, rec hash.Hash) string {
	if h, err := w12Settled(ctx, client, w.prefix); err != nil || h != m {
		return fmt.Sprintf("rig: turning auto_version on moved head to %s (%v), want the merge %s", h, err, m)
	}
	edit := pfEnt("a write at doc, auto-versioned")
	if _, err := w.c.TreePut(ctx, w.prefix+"doc", edit); err != nil {
		return "rig: put doc: " + err.Error()
	}
	h, err := w12Settled(ctx, client, w.prefix)
	if err != nil {
		return "read head after the write: " + err.Error()
	}
	if h == m {
		return "rig: auto-version did not move the head on a write at doc, so this row proves nothing about what it leaves"
	}
	he, err := w.entry(h)
	if err != nil {
		return "read auto-version's version: " + err.Error()
	}
	if got, _, _ := w.at(he.Root, "doc"); got != edit.ContentHash {
		return fmt.Sprintf("auto-version's version binds %s at doc, want the write %s", got, edit.ContentHash)
	}
	if msg := w.wantMarker(he.Root, ".conflicts/doc", "auto-version's version of a write at doc"); msg != "" {
		return msg
	}
	if got, bound, err := treeBoundAt(ctx, client, w.prefix+".conflicts/doc"); err != nil || !bound || got != rec {
		return fmt.Sprintf("after auto-version the live tree binds %s at .conflicts/doc (bound %v, %v), want the record %s left as it was: auto-version binds nothing under .conflicts/ (§20.2)", got, bound, err, rec)
	}
	return ""
}

func w12AskedEndsCopies(ctx context.Context, client *PeerClient) string {
	w := newPfWire(ctx, client, "pfaskedcopies")
	f, _, _, msg := w12Open(w, 2, "keep-both")
	if msg != "" {
		return msg
	}
	copies, err := keptCopies(ctx, client, w.prefix)
	if err != nil || len(copies) != 1 {
		return fmt.Sprintf("rig: keep-both kept %d copies (%v), want 1", len(copies), err)
	}
	var copyName string
	for k := range copies {
		copyName = k
	}
	asked, err := w.mergeWith(f.writes[0], f.writes[1], "source-wins")
	if err != nil {
		return "merge with source-wins: " + err.Error()
	}
	if asked.Version.IsZero() {
		return fmt.Sprintf("the asked merge answered %s %v with no version", asked.Status, asked.Conflicts)
	}
	av, err := w.entry(asked.Version)
	if err != nil {
		return "read the asked merge: " + err.Error()
	}
	if got, _, err := w.at(av.Root, "doc"); err != nil || got != f.ents[1] {
		return fmt.Sprintf("doc binds %s (%v), want the remote's write %s (source-wins)", got, err, f.ents[1])
	}
	if msg := w.wantMarker(av.Root, ".conflicts/doc", "the asked merge"); msg != "" {
		return msg
	}
	if h, bound, err := w.at(av.Root, copyName); err != nil || bound {
		return fmt.Sprintf("the asked merge's version binds %s at the kept copy %s (bound %v, %v): the merge closed its unit, so the copy is unbound, never the marker (§11.3)", h, copyName, bound, err)
	}
	if h, live, _ := treeBoundAt(ctx, client, w.prefix+copyName); live {
		return fmt.Sprintf("the live tree still binds %s at the kept copy %s after the asked merge", h, copyName)
	}
	return w.w12NoLiveRecord("doc", "the asked merge")
}

// w12Settled is prefix's head once two reads 300 ms apart agree.
func w12Settled(ctx context.Context, client *PeerClient, prefix string) (hash.Hash, error) {
	prev, err := revHead(ctx, client, prefix)
	for i := 0; err == nil && i < 20; i++ {
		time.Sleep(300 * time.Millisecond)
		var cur hash.Hash
		if cur, err = revHead(ctx, client, prefix); err == nil && cur == prev {
			return cur, nil
		}
		prev = cur
	}
	if err == nil {
		err = fmt.Errorf("head still moving after 6 s")
	}
	return prev, err
}

// REV-NOTHING-COMING-IN-WRITES-NOTHING (EXTENSION-REVISION 4.1 §2.2, §4.4.4,
// §11.2a; arch -19-l A-19l-1, ruling go's G-19d-1 for the pseudocode): a
// merge that answers already_in_sync or already_ahead writes nothing, the
// live tree's records included. It was a measurement while 4.0 said both.
// Red under mut_nothinginrecords (the record steps before the early return).
const (
	rowPfMergeNothingIn = "rev_pf_nothing_coming_in_writes_nothing"
	refPfMergeNothingIn = "EXTENSION-REVISION 4.1 §2.2, §4.4.4, §11.2a, its row REV-NOTHING-COMING-IN-WRITES-NOTHING: with doc open at the head D and a record at .conflicts/stray in the live tree that D does not bind, going in (no per-call value) with D answers already_in_sync, and with an ancestor of D already_ahead: no version, head unmoved, the stray still bound"
)

func runPfMergeNothingIn(ctx context.Context, client *PeerClient, r *CheckRunner) {
	r.Run(rowPfMergeNothingIn, func() CheckOutcome {
		cleared, msg := w12MergeNothingIn(ctx, client)
		switch {
		case msg != "":
			return FailCheck(fmt.Sprintf("REV-NOTHING-COMING-IN-WRITES-NOTHING FAIL: %s", msg))
		case len(cleared) > 0:
			return FailCheck(fmt.Sprintf("REV-NOTHING-COMING-IN-WRITES-NOTHING FAIL: a merge with nothing coming in unbound the stray live record: %s. It writes nothing, under .conflicts/ or anywhere (4.1 §2.2, §4.4.4)", strings.Join(cleared, "; ")))
		}
		return PassCheck("a merge with nothing coming in, already_in_sync and already_ahead, names no version, moves no head and leaves the stray live record bound (4.1 §2.2)")
	})
}

// w12MergeNothingIn answers which arms unbound the stray, or a failure.
func w12MergeNothingIn(ctx context.Context, client *PeerClient) ([]string, string) {
	w := newPfWire(ctx, client, "pfmergenothing")
	f, m, _, msg := w12Open(w, 2, "")
	if msg != "" {
		return nil, msg
	}
	me, err := w.entry(m)
	if err != nil {
		return nil, "read the merge: " + err.Error()
	}
	rh, out, ok := w.mustRecordHash(me.Root, "doc")
	if !ok {
		return nil, out.message
	}
	stray, err := w.get(me.Root, rh)
	if err != nil {
		return nil, "rig: fetch the record: " + err.Error()
	}
	var left []string
	for _, arm := range []struct {
		name, want string
		remote     hash.Hash
	}{
		{"of the head", "already_in_sync", m},
		{"of an ancestor", "already_ahead", f.writes[0]},
	} {
		if _, err := w.c.TreePut(ctx, w.prefix+".conflicts/stray", stray); err != nil {
			return nil, "rig: put the stray record: " + err.Error()
		}
		resp, err := w.c.RevisionExecute(ctx, "merge", types.RevisionMergeParamsData{Prefix: w.prefix, RemoteVersion: arm.remote})
		if err != nil {
			return nil, "merge " + arm.name + ": " + err.Error()
		}
		var res types.RevisionMergeResultData
		if resp.Status != 200 {
			return nil, fmt.Sprintf("merge %s answered %d %s, want 200 %s", arm.name, resp.Status, revisionErrorCode(resp), arm.want)
		}
		if _, err := decodeRevisionResult(resp, &res); err != nil {
			return nil, "decode the merge " + arm.name + ": " + err.Error()
		}
		if res.Status != arm.want {
			return nil, fmt.Sprintf("rig: merge %s answered %s, want %s", arm.name, res.Status, arm.want)
		}
		if !res.Version.IsZero() {
			return nil, fmt.Sprintf("merge %s answered %s naming version %s; it names none (§4.5)", arm.name, arm.want, res.Version)
		}
		if h, err := revHead(ctx, client, w.prefix); err != nil || h != m {
			return nil, fmt.Sprintf("merge %s (%s) moved head to %s (%v), want %s", arm.name, arm.want, h, err, m)
		}
		if _, bound, err := treeBoundAt(ctx, client, w.prefix+".conflicts/stray"); err != nil {
			return nil, "read the live tree's .conflicts/stray: " + err.Error()
		} else if !bound {
			left = append(left, arm.want)
		} else if _, err := client.TreeRemove(ctx, w.prefix+".conflicts/stray"); err != nil {
			return nil, "rig: remove the stray: " + err.Error()
		}
	}
	return left, ""
}
