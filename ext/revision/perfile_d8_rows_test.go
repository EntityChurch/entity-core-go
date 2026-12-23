package revision

// The per-file DRAFT 8 rows (§15.5), in process, and §15.3's reading.

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// REV-AGREED-PATH-STANDS, the stale-member arm (§15.1): an edit against a
// delete at p goes in under preserve-on-conflict as the edit, with no record;
// the rule then changes to deletion-wins. A peer that last synced before the
// edit and the delete writes q, so the cover's members bind p differently:
// the one holding p's whole frontier binds the edit, the stale one the older
// entity. p keeps the edit at either order, with no record. Red under
// mut_pfstalemember (DRAFT 7's §12.2: the members differ, the frontier is
// read under the new rule, and p is deleted with nobody having written it).
func TestPerFile_RevAgreedPathStands_StaleMember(t *testing.T) {
	r := newPfRig(t)
	old := r.ent(map[string]any{"x": 0})
	base := r.commit(hash.Hash{}, map[string]hash.Hash{"p": old, "q": r.ent(map[string]any{"q": 0}),
		mergeRulePath: r.rule("manual", "preserve-on-conflict")})
	Z := r.commit(base, map[string]hash.Hash{"q": r.ent(map[string]any{"q": 1})})
	edit := r.ent(map[string]any{"x": 1})
	d := r.goIn(r.commit(base, map[string]hash.Hash{"p": edit}), r.commit(base, map[string]hash.Hash{"p": {}}))
	if r.at(d, "p") != edit || r.record(d, "p") != nil {
		t.Fatal("rig: preserve-on-conflict does not keep the edit with no record")
	}
	X := r.commit(d, map[string]hash.Hash{mergeRulePath: r.rule("manual", "deletion-wins")})
	if r.at(Z, "p") != old {
		t.Fatal("rig: the stale member does not bind the older entity")
	}
	m := r.goIn(X, Z)
	if m2 := r.goIn(Z, X); m2 != m {
		t.Fatalf("one cover, two versions: %s, %s", m, m2)
	}
	if r.at(m, "p") != edit {
		t.Fatalf("p binds %s, want the edit the member holding its whole frontier binds: a member only behind at p decided nothing", r.at(m, "p"))
	}
	if r.record(m, "p") != nil {
		t.Fatal("a path the deciding member binds with no record was given one")
	}
	// The receiver's check computes the same root (§9.2).
	if bad := newPfWalk(r.cs, nil).checkHistory(m); bad != nil {
		t.Fatalf("the derived version does not recompute at %s", bad.path)
	}
	// Where the deciding members disagree, the rule read decides: a later
	// edit against a delete, under the new rule, is the delete.
	e2 := r.ent(map[string]any{"x": 2})
	later := r.goIn(r.commit(m, map[string]hash.Hash{"p": e2}), r.commit(m, map[string]hash.Hash{"p": {}}))
	if !r.at(later, "p").IsZero() {
		t.Fatalf("a later edit against a delete binds %s at p, want the delete: the new rule decides it", r.at(later, "p"))
	}
}

// REV-WRITER-RECORDS, the marker arms (§15.2): a version that accepts binds
// the marker at .conflicts/{p}, whether the root it was handed still holds
// the record or not, and a commit elsewhere on top of it carries the marker,
// whether its live tree holds it or not (a live tree never does). A derived
// root binds no marker there. Red under mut_pfmarkeromit (the writer omits
// the marker in either).
func TestPerFile_RevWriterRecords_MarkerWriter(t *testing.T) {
	r := newPfRig(t)
	d, _, _, _ := openRecord(r)
	de, _ := loadVersionFromStore(r.cs, d)
	isMarker := func(root hash.Hash) bool {
		h, found := newPfWalk(r.cs, nil).raw(root, conflictsDir+"p")
		return found && types.IsDeletionMarker(h)
	}

	acc := r.commit(d, map[string]hash.Hash{conflictsDir + "p": {}})
	if !isMarker(r.rootOf(acc)) {
		t.Error("an accept binds no marker at the record")
	}
	edit := r.ent(map[string]any{"x": 9})
	for _, tc := range []struct {
		name string
		drop bool // the root handed to the writer lacks the record
	}{{"the record left in the live tree", false}, {"the record gone from the live tree", true}} {
		live, err := tree.TriePutAll(r.cs, de.Root, []tree.Binding{{Path: "p", Hash: edit}})
		if err == nil && tc.drop {
			live, err = tree.TrieRemove(r.cs, live, conflictsDir+"p")
		}
		if err != nil {
			t.Fatal(err)
		}
		got, _, _, err := writerRecords(r.cs, de.Root, live)
		if err != nil {
			t.Fatal(err)
		}
		if !isMarker(got) {
			t.Errorf("an edit at p, %s: no marker at the record", tc.name)
		}
	}

	ae, _ := loadVersionFromStore(r.cs, acc)
	q := r.ent(map[string]any{"q": 1})
	live, err := tree.TriePutAll(r.cs, ae.Root, []tree.Binding{{Path: "q", Hash: q}})
	if err != nil {
		t.Fatal(err)
	}
	bare, err := tree.TrieRemove(r.cs, live, conflictsDir+"p")
	if err != nil {
		t.Fatal(err)
	}
	for name, root := range map[string]hash.Hash{"handed the marker": live, "handed none": bare} {
		got, _, _, err := writerRecords(r.cs, ae.Root, root)
		if err != nil {
			t.Fatal(err)
		}
		if !isMarker(got) {
			t.Errorf("a commit elsewhere on top of the accept, %s: the marker is not carried", name)
		}
	}

	other := r.commit(d, map[string]hash.Hash{"w": q})
	if _, found := r.raw(r.goIn(acc, other), conflictsDir+"p"); found {
		t.Error("a derived root binds something at the closed record: it binds only the records it computes")
	}
}

// REV-WRITER-RECORDS, the marker arms, at the peer that checks (§15.2, §12.3):
// a version that accepts and binds no marker, or a commit on top of an
// accept that drops it, is refused 409 derived_mismatch at the record. Red
// under mut_pfmarkerabsent (the check reads a marker and an absence as one
// value: A-17d-2), and under mut_pfmarkeromit (the conformant versions the
// row accepts then lack their marker).
func TestPerFile_RevWriterRecords_MarkerCheck(t *testing.T) {
	r := newPfRig(t)
	d, _, _, _ := openRecord(r)
	de, _ := loadVersionFromStore(r.cs, d)
	edit := r.ent(map[string]any{"x": 9})
	acc := r.commit(d, map[string]hash.Hash{conflictsDir + "p": {}})
	unmarked := func() hash.Hash {
		root, err := tree.TriePutAll(r.cs, de.Root, []tree.Binding{{Path: "p", Hash: edit}})
		if err == nil {
			root, err = tree.TrieRemove(r.cs, root, conflictsDir+"p")
		}
		if err != nil {
			t.Fatal(err)
		}
		return r.version(root, false, d)
	}()
	for _, tc := range []struct {
		name string
		v    hash.Hash
		bad  string // the path refused, "" = accepted
	}{
		{"an accept", acc, ""},
		{"an edit at p", r.commit(d, map[string]hash.Hash{"p": edit}), ""},
		{"a commit elsewhere on top of the accept", r.commit(acc, map[string]hash.Hash{"q": edit}), ""},
		{"an edit at p binding no marker", unmarked, conflictsDir + "p"},
		{"a commit on top of the accept dropping the marker", r.omit(acc, conflictsDir+"p"), conflictsDir + "p"},
	} {
		bad := newPfWalk(r.cs, nil).checkHistory(tc.v)
		switch {
		case tc.bad == "" && bad != nil:
			t.Errorf("%s: refused at %s", tc.name, bad.path)
		case tc.bad != "" && (bad == nil || bad.version != tc.v || bad.path != tc.bad):
			t.Errorf("%s: %+v, want refused naming the version at %s", tc.name, bad, tc.bad)
		case tc.bad != "":
			resp := derivedMismatchResponse(bad)
			if ed, _ := types.ErrorDataFromEntity(resp.Result); resp.Status != 409 || ed.Code != "derived_mismatch" {
				t.Errorf("%s: answered %d %s, want 409 derived_mismatch", tc.name, resp.Status, ed.Code)
			}
		}
	}
}

// §15.3: a version that writes only a member of p's unit (here the record,
// by accepting) and omits p holds what its base state shows at p. Read as
// a delete, the accept of a conflict would delete the file it accepted. No
// mutation tag: a conformant writer never omits p (EXTENSION-REVISION §6.1);
// this is what a reader counts when one does.
func TestPerFile_AMemberOnlyWriteHoldsWhatItsVersionShows(t *testing.T) {
	r := newPfRig(t)
	d, _, _, _ := openRecord(r)
	shown := r.at(d, "p")
	de, _ := loadVersionFromStore(r.cs, d)
	_ = putMarker(r.cs, []tree.Binding{{Path: conflictsDir + "p", Hash: types.CanonicalDeletionMarkerHash()}})
	root, err := tree.TriePutAll(r.cs, de.Root, []tree.Binding{{Path: conflictsDir + "p", Hash: types.CanonicalDeletionMarkerHash()}})
	if err == nil {
		root, err = tree.TrieRemove(r.cs, root, "p")
	}
	if err != nil {
		t.Fatal(err)
	}
	X := r.version(root, false, d)
	w := newPfWalk(r.cs, nil)
	if !w.writes(X, "p") {
		t.Fatal("rig: the accept does not write p's unit")
	}
	if got := w.entAt(X, "p"); got != shown {
		t.Fatalf("the accept's write at p is %s, want the entity its base state shows", got)
	}
	Q := r.commit(d, map[string]hash.Hash{"q": r.ent(map[string]any{"q": 1})})
	for _, m := range []hash.Hash{r.goIn(X, Q), r.goIn(Q, X)} {
		if r.at(m, "p") != shown || r.record(m, "p") != nil {
			t.Fatalf("after the accept meets a write elsewhere, p binds %s (record %v), want what was shown, closed", r.at(m, "p"), r.record(m, "p"))
		}
	}
}
