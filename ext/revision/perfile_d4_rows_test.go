package revision

// The per-file DRAFT 3 and DRAFT 4 rows (§10.11, §11.8), in process, on the
// spike's model (perfile.go). Each names the mutation tag it is red under
// (mutations.go); a row with none names why.

import (
	"math/rand"
	"strings"
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// omit is a writing version on parent whose root omits paths: a road that is
// not a commit, which would bind the marker.
func (r *pfRig) omit(parent hash.Hash, paths ...string) hash.Hash {
	r.t.Helper()
	pe, _ := loadVersionFromStore(r.cs, parent)
	root := pe.Root
	for _, p := range paths {
		var err error
		if root, err = tree.TrieRemove(r.cs, root, p); err != nil {
			r.t.Fatal(err)
		}
	}
	return r.version(root, false, parent)
}

// raw is v's binding at path as bound, the marker included.
func (r *pfRig) raw(v hash.Hash, path string) (hash.Hash, bool) {
	e, _ := loadVersionFromStore(r.cs, v)
	return newPfWalk(r.cs, nil).raw(e.Root, path)
}

func (r *pfRig) rootOf(v hash.Hash) hash.Hash {
	e, _ := loadVersionFromStore(r.cs, v)
	return e.Root
}

// step is the transcription step from's root to to's takes at path, if any.
func (r *pfRig) step(from, to hash.Hash, path string) (transcriptionStep, bool) {
	r.t.Helper()
	steps, err := transcriptionDiff(r.cs, r.rootOf(from), r.rootOf(to))
	if err != nil {
		r.t.Fatal(err)
	}
	for _, s := range steps {
		if s.Path == path {
			return s, true
		}
	}
	return transcriptionStep{}, false
}

// REV-DELETE-IS-THE-MARKER (§10.6, §10.5): one peer deletes p while another
// writes q. The derived root binds the canonical marker at p in both orders,
// and the transcription unbinds p. A version that omits p while its base
// binds it leaves p as it was. Red under mut_pfabsence (the omission is a
// delete).
func TestPerFile_RevDeleteIsTheMarker(t *testing.T) {
	r := newPfRig(t)
	e0 := r.ent(map[string]any{"x": 0})
	base := r.commit(hash.Hash{}, map[string]hash.Hash{"p": e0, "q": r.ent(map[string]any{"q": 0}), mergeRulePath: r.rule("manual", "")})
	del := r.commit(base, map[string]hash.Hash{"p": {}})
	other := r.commit(base, map[string]hash.Hash{"q": r.ent(map[string]any{"q": 1})})
	d := r.goIn(del, other)
	if d2 := r.goIn(other, del); d2 != d {
		t.Fatalf("one cover, two versions: %s, %s", d, d2)
	}
	if h, ok := r.raw(d, "p"); !ok || !types.IsDeletionMarker(h) {
		t.Fatalf("the derived root binds %v (found %v) at p, want the canonical marker", h, ok)
	}
	if s, ok := r.step(other, d, "p"); !ok || !types.IsDeletionMarker(s.To) {
		t.Fatal("the transcription does not unbind p")
	}

	o := r.omit(base, "p")
	if newPfWalk(r.cs, nil).writes(o, "p") {
		t.Fatal("a version that omits p writes p (§10.5: absence is no opinion)")
	}
	d3 := r.goIn(o, other)
	if r.at(d3, "p") != e0 {
		t.Fatalf("p binds %s after an omission, want what it was", r.at(d3, "p"))
	}
	if _, ok := r.step(base, o, "p"); ok {
		t.Fatal("transcribing the omission touches p")
	}
}

// REV-DELETE-IS-THE-MARKER, §11.5's case: under deterministic, member X
// holds {d, e} and shows e; Y writes e₃ from e; a commit Z on X elsewhere.
// The frontier under {Z, Y} is {d, Y}, and where the marker sorts below e₃
// the state is a delete. The root binds the marker though no member of the
// cover binds it. Under mut_pfcover (go's G-16i-2 as built: the marker where
// a member binds the path at all) the root is the same: Z binds e and Y e₃.
// This case does not separate the two readings;
// TestPerFile_RevDisplayEndedUnbound does.
func TestPerFile_RevDeleteIsTheMarkerDeterministic(t *testing.T) {
	r := newPfRig(t)
	marker := types.CanonicalDeletionMarkerHash()
	_ = putMarker(r.cs, []tree.Binding{{Hash: marker}})
	base := r.commit(hash.Hash{}, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 0}), mergeRulePath: r.rule("manual", "deterministic")})
	var low, high hash.Hash
	for i := 1; low.IsZero() || high.IsZero(); i++ {
		h := r.ent(map[string]any{"x": i})
		if contentLess(r.cs, h, marker) {
			if low.IsZero() {
				low = h
			}
		} else if high.IsZero() {
			high = h
		}
	}
	d := r.commit(base, map[string]hash.Hash{"p": {}})
	e := r.commit(base, map[string]hash.Hash{"p": low})
	X := r.goIn(d, e)
	if r.at(X, "p") != low {
		t.Fatal("rig: deterministic does not show the edit below the marker")
	}
	Z := r.commit(X, map[string]hash.Hash{"o": r.ent(map[string]any{"o": 1})})
	Y := r.commit(e, map[string]hash.Hash{"p": high})
	for _, m := range []hash.Hash{Z, Y} {
		if h, _ := r.raw(m, "p"); types.IsDeletionMarker(h) {
			t.Fatal("rig: a member of the cover binds the marker at p")
		}
	}
	got := r.goIn(Z, Y)
	if got2 := r.goIn(Y, Z); got2 != got {
		t.Fatalf("one cover, two versions: %s, %s", got, got2)
	}
	if h, ok := r.raw(got, "p"); !ok || !types.IsDeletionMarker(h) {
		t.Fatalf("the root binds %v (found %v) at p, want the marker: the state is read from the frontier {d, Y}", h, ok)
	}
}

// REV-DISPLAY-ENDED-UNBOUND (§11.3) and the root's half of §10.6: under
// keep-both, p open between A and B with B's entity kept beside, and a
// commit elsewhere on top of it, which carries the copy. B's writer, holding
// only B, writes p again. Going in, the frontier is {A, B'}: B's copy is a
// display that ended. The root binds nothing there (no write ever was), and
// the transcription unbinds it where live still holds it. A copy a person
// edited is a write, and stays. Red under mut_pfcover (go's G-16i-2 as
// built: a writing member of the cover binds the copy, so the root binds the
// marker; without the commit elsewhere no writing member binds it and the
// two readings agree) and mut_pfdisplaykept (live keeps the copy).
func TestPerFile_RevDisplayEndedUnbound(t *testing.T) {
	r := newPfRig(t)
	base := r.commit(hash.Hash{}, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 0}), mergeRulePath: r.rule("keep-both", "")})
	a, b := r.ent(map[string]any{"x": 1}), r.ent(map[string]any{"x": 2})
	A := r.commit(base, map[string]hash.Hash{"p": a})
	B := r.commit(base, map[string]hash.Hash{"p": b})
	d := r.goIn(A, B)
	shown, kept, keptV := a, b, B
	if r.at(d, "p") == b {
		shown, kept, keptV = b, a, A
	}
	copyPath := keepBothName("p", kept)
	if r.at(d, copyPath) != kept {
		t.Fatal("rig: keep-both kept no copy")
	}
	k2 := r.ent(map[string]any{"x": 3})
	K2 := r.commit(keptV, map[string]hash.Hash{"p": k2})
	elsewhere := r.commit(d, map[string]hash.Hash{"o": r.ent(map[string]any{"o": 1})})
	if r.at(elsewhere, copyPath) != kept {
		t.Fatal("rig: the commit elsewhere does not carry the copy")
	}
	got := r.goIn(elsewhere, K2)
	if got2 := r.goIn(K2, elsewhere); got2 != got {
		t.Fatalf("one cover, two versions: %s, %s", got, got2)
	}
	if h, ok := r.raw(got, copyPath); ok {
		t.Fatalf("the root binds %v at the ended copy, want nothing: no write ever was there (§10.6)", h)
	}
	r.recordNames(got, "p", shown, k2)
	// The transcription's half runs only where the spike is on.
	if s, ok := r.step(elsewhere, got, copyPath); !ok || !types.IsDeletionMarker(s.To) || s.From != kept {
		t.Fatal("the transcription does not unbind the ended copy where live holds it (§11.3)")
	}

	// A person edited the copy: their write, which stays.
	edited := r.ent(map[string]any{"x": 4})
	E := r.commit(d, map[string]hash.Hash{copyPath: edited})
	if got := r.goIn(E, K2); r.at(got, copyPath) != edited {
		t.Fatalf("the edited copy binds %s, want the person's edit", r.at(got, copyPath))
	}
}

// openRecord is p open between two writes under manual: the derived
// version, its record, and the two writes.
func openRecord(r *pfRig) (d, w1, w2 hash.Hash, rec hash.Hash) {
	r.t.Helper()
	base := r.commit(hash.Hash{}, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 0}), mergeRulePath: r.rule("manual", "")})
	w1 = r.commit(base, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 1})})
	w2 = r.commit(base, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 2})})
	d = r.goIn(w1, w2)
	rec = r.at(d, conflictsDir+"p")
	if rec.IsZero() {
		r.t.Fatal("rig: no record")
	}
	return d, w1, w2, rec
}

// REV-LEFTOVER-RECORD-IS-NOT-A-WRITE (§11.2): X accepts p's conflict; Y
// holds X's version with the record left in its live tree and commits q
// through a road that leaves it (the version binds it). Z writes p
// concurrently from the conflict. Y's version writes nothing at p, and going
// in, p is open between X's accept and Z's write. Red under mut_pfrecordwrite
// (DRAFT 3 §10.7: the present record is a write, and the record names Y).
func TestPerFile_RevLeftoverRecordIsNotAWrite(t *testing.T) {
	r := newPfRig(t)
	d, _, _, rec := openRecord(r)
	X := r.commit(d, map[string]hash.Hash{conflictsDir + "p": {}})
	z := r.ent(map[string]any{"x": 9})
	Z := r.commit(d, map[string]hash.Hash{"p": z})
	xe, _ := loadVersionFromStore(r.cs, X)
	yroot, err := tree.TriePutAll(r.cs, xe.Root, []tree.Binding{{Path: conflictsDir + "p", Hash: rec}, {Path: "q", Hash: r.ent(map[string]any{"q": 1})}})
	if err != nil {
		t.Fatal(err)
	}
	Y := r.version(yroot, false, X)
	if newPfWalk(r.cs, nil).writes(Y, "p") {
		t.Fatal("a record present in the version and not in its base state is a write to p")
	}
	got := r.goIn(Y, Z)
	rc := r.record(got, "p")
	if rc == nil || len(rc.Frontier) != 2 {
		t.Fatal("p is not open between the accept and the concurrent write")
	}
	want := map[hash.Hash]bool{X: true, Z: true}
	for _, m := range rc.Frontier {
		if !want[m.Version] {
			t.Fatalf("the record names %s; want X's accept and Z's write (p's real frontier)", m.Version)
		}
	}
}

// REV-ACCEPT-IS-AN-ABSENCE (§11.2): the record's absence writes p at the
// entity shown, and the conflict closes at a peer that receives it. In a
// version that absence is the marker, which a commit binds where the live
// tree lacks the record (§10.5). A version that omits the record has no
// opinion there (§10.5), and is refused on receipt (§12.3,
// REV-WRITER-RECORDS: "binding none where it wrote no unit and the base
// binds one"); go read an omission as an accept until DRAFT 5 (go -16-l).
// No mutation: this is the half §11.2 keeps.
func TestPerFile_RevAcceptIsAnAbsence(t *testing.T) {
	t.Run("omitted", func(t *testing.T) {
		r := newPfRig(t)
		d, _, _, _ := openRecord(r)
		om := r.omit(d, conflictsDir+"p")
		w := newPfWalk(r.cs, nil)
		if w.writes(om, "p") {
			t.Fatal("a version that omits the record writes p: an omission is no opinion (§10.5)")
		}
		e, _ := loadVersionFromStore(r.cs, om)
		if bad := w.checkRecords(om, e); bad == nil || bad.version != om || bad.path != conflictsDir+"p" {
			t.Fatalf("an omitted record its base state binds is not refused at %sp: %+v", conflictsDir, bad)
		}
	})
	for _, how := range []string{"marker"} {
		t.Run(how, func(t *testing.T) {
			r := newPfRig(t)
			d, w1, w2, _ := openRecord(r)
			shown := r.at(d, "p")
			acc := r.commit(d, map[string]hash.Hash{conflictsDir + "p": {}})
			if !newPfWalk(r.cs, nil).writes(acc, "p") {
				t.Fatal("the record's absence is no write to p")
			}
			other := r.goIn(w2, w1)
			for _, got := range []hash.Hash{r.goIn(other, acc), r.goIn(acc, other)} {
				if r.record(got, "p") != nil || r.at(got, "p") != shown {
					t.Fatal("the accept did not close the conflict at a peer that received it")
				}
			}
		})
	}
}

// REV-RECORD-IS-COMPUTED (§10.7): a version on top of a closed conflict
// that still binds the stale record, met with a concurrent write elsewhere:
// no conflict at the peer that goes in. Go never read .conflicts/ as a
// frontier path, so the row's mutation has no tag; mut_pfrecordwrite is the
// nearest, and the row is green under it, since nothing concurrent writes p.
func TestPerFile_RevRecordIsComputed(t *testing.T) {
	r := newPfRig(t)
	d, _, _, rec := openRecord(r)
	X := r.commit(d, map[string]hash.Hash{conflictsDir + "p": {}})
	xe, _ := loadVersionFromStore(r.cs, X)
	yroot, _ := tree.TriePutAll(r.cs, xe.Root, []tree.Binding{{Path: conflictsDir + "p", Hash: rec}})
	Y := r.version(yroot, false, X)
	W := r.commit(X, map[string]hash.Hash{"w": r.ent(map[string]any{"w": 1})})
	for _, got := range []hash.Hash{r.goIn(Y, W), r.goIn(W, Y)} {
		if r.record(got, "p") != nil {
			t.Fatal("a stale record a version bound is a conflict at the peer that went in")
		}
	}
	// The writer's road does not carry it at all.
	if got, _, _, err := writerRecords(r.cs, xe.Root, yroot); err != nil || !newPfWalk(r.cs, nil).at(got, conflictsDir+"p").IsZero() {
		t.Fatal("the writer's version carries a record its parent does not bind")
	}
}

// The writer's side of §11.2: a record the live tree holds with other bytes
// than the base state's is not the version's, and not dropped either, which
// would accept the conflict. The version binds the base state's record.
func TestPerFile_WriterRestoresTheBaseRecord(t *testing.T) {
	r := newPfRig(t)
	d, _, _, rec := openRecord(r)
	de, _ := loadVersionFromStore(r.cs, d)
	stale := r.ent(map[string]any{"not": "the record"})
	live, _ := tree.TriePutAll(r.cs, de.Root, []tree.Binding{{Path: conflictsDir + "p", Hash: stale}, {Path: "q", Hash: r.ent(map[string]any{"q": 1})}})
	got, dropped, restored, err := writerRecords(r.cs, de.Root, live)
	if err != nil {
		t.Fatal(err)
	}
	w := newPfWalk(r.cs, nil)
	if w.at(got, conflictsDir+"p") != rec || restored[conflictsDir+"p"] != rec || len(dropped) != 0 {
		t.Fatalf("the version binds %s at the record (restored %v, dropped %v), want the base state's", w.at(got, conflictsDir+"p"), restored, dropped)
	}
	v := r.version(got, false, d)
	if w.writes(v, "p") || r.record(v, "p") == nil {
		t.Fatal("a commit elsewhere closed the conflict")
	}
}

// REV-UNRELATED-HISTORIES-SYNC (§11.4): two peers each write p and q with no
// common version. Going in, p (two entities) is open under the default rule,
// q (one entity) is bound, and both orders mint one version. Go's handler
// reaches the same sync merge: checkRelationship answers diverged, never a
// refusal. No mutation: nothing at go refused it.
func TestPerFile_RevUnrelatedHistoriesSync(t *testing.T) {
	r := newPfRig(t)
	q := r.ent(map[string]any{"q": 1})
	P := r.commit(hash.Hash{}, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 1}), "q": q})
	Q := r.commit(hash.Hash{}, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 2}), "q": q})
	got := r.goIn(P, Q)
	if got2 := r.goIn(Q, P); got2 != got {
		t.Fatalf("one cover, two versions: %s, %s", got, got2)
	}
	if r.record(got, "p") == nil || r.at(got, "q") != q || r.record(got, "q") != nil {
		t.Fatal("p is not open, or q is not bound with no record")
	}
	if rel, _ := checkRelationship(r.cs, P, Q); rel != relDiverged {
		t.Fatalf("checkRelationship answers %q for two unrelated histories, want diverged", rel)
	}
}

// REV-OWN-HANDLER-REQUEST (§10.2): a handler that returns its local side, at
// two peers with one configuration, mints one resolution. A frontier of
// three entities never reaches it. No tag: G-16g-2's mapping is go's own,
// built from the start.
func TestPerFile_RevOwnHandlerRequest(t *testing.T) {
	r := newPfRig(t)
	base := r.commit(hash.Hash{}, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 0}), mergeRulePath: r.rule("manual", "")})
	a := r.commit(base, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 1})})
	b := r.commit(base, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 2})})
	calls := 0
	local := func(_ string, _, l, _ hash.Hash) (hash.Hash, bool) { calls++; return l, true }
	P, Q := r.goInWith(a, b, local), r.goInWith(b, a, local)
	if P != Q {
		t.Fatalf("two peers with one configuration minted two resolutions: %s, %s", P, Q)
	}
	// One hash is not enough: two peers that both left p open sit on one
	// derived version too (rust -18-j §1). The head is the write, p closed.
	if pe, _ := loadVersionFromStore(r.cs, P); pe.Derived || calls == 0 || r.record(P, "p") != nil {
		t.Fatalf("the one hash is not a resolution: derived %v, %d calls, record %v", pe.Derived, calls, r.record(P, "p") != nil)
	}
	c := r.commit(base, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 3})})
	calls = 0
	three := r.goInWith(r.goIn(a, b), c, local)
	if calls != 0 || r.record(three, "p") == nil {
		t.Fatalf("a frontier of three entities reached the handler (%d calls) or closed", calls)
	}

	// R-18j-1: "exactly two entities", not two writes. Two writes of one
	// entity are one value (§2.2), so a frontier {a: e1, a2: e1, b: e2} is
	// two entities and reaches the handler. Mutation mut_owncountswrites.
	a2 := r.commit(base, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 1}), "q": r.ent(map[string]any{"q": 1})})
	if a2 == a {
		t.Fatal("rig: the second write of one entity is the same version")
	}
	calls = 0
	twoOfOne := r.goInWith(r.goIn(a, a2), b, local)
	if calls != 1 || r.record(twoOfOne, "p") != nil {
		t.Fatalf("a frontier of three writes and two entities: %d handler calls, open %v; want one call and p closed", calls, r.record(twoOfOne, "p") != nil)
	}
}

// R-18j-2 (§11.3, §19.3): a peer's own resolution of a keep-both unit
// unbinds its kept copies, as an asked merge does; it never binds the marker
// there. Mutation mut_owncopiesmarked.
func TestPerFile_RevOwnResolutionUnbindsCopies(t *testing.T) {
	r := newPfRig(t)
	base := r.commit(hash.Hash{}, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 0}), mergeRulePath: r.rule("keep-both", "")})
	e1, e2 := r.ent(map[string]any{"x": 1}), r.ent(map[string]any{"x": 2})
	a := r.commit(base, map[string]hash.Hash{"p": e1})
	b := r.commit(base, map[string]hash.Hash{"p": e2})
	d := r.goIn(a, b)
	var copies []string
	for _, e := range []hash.Hash{e1, e2} {
		if c := keepBothName("p", e); !r.at(d, c).IsZero() {
			copies = append(copies, c)
		}
	}
	if r.record(d, "p") == nil || len(copies) == 0 {
		t.Fatal("rig: keep-both left no open unit with a kept copy")
	}
	merged := r.ent(map[string]any{"x": 3})
	v := r.goInWith(a, b, func(string, hash.Hash, hash.Hash, hash.Hash) (hash.Hash, bool) { return merged, true })
	if r.at(v, "p") != merged || r.record(v, "p") != nil {
		t.Fatal("the own resolution did not resolve p")
	}
	ve, _ := loadVersionFromStore(r.cs, v)
	for _, c := range copies {
		// at() reads the marker as absent; an ended display binds nothing.
		if h, found, err := newPfWalk(r.cs, nil).lookup(ve.Root, c); err != nil || found {
			t.Fatalf("the own resolution still binds %s at the kept copy %s (%v); an ended display is unbound, never the marker (§11.3)", h, c, err)
		}
	}
}

// hidingStore is a content store that does not hold the versions in hide:
// a shallow boundary.
type hidingStore struct {
	store.ContentStore
	hide map[hash.Hash]bool
}

func (s hidingStore) Get(h hash.Hash) (entity.Entity, bool) {
	if s.hide[h] {
		return entity.Entity{}, false
	}
	return s.ContentStore.Get(h)
}

func (s hidingStore) Has(h hash.Hash) bool { return !s.hide[h] && s.ContentStore.Has(h) }

// REV-DERIVED-SHALLOW-UNCHECKED (§10.3): a derived version whose parent is
// not held is not refused and not recorded as checked; once the parent is
// held, it is checked. A forged one is refused only then.
func TestPerFile_RevDerivedShallowUnchecked(t *testing.T) {
	r := newPfRig(t)
	d, w1, _, _ := openRecord(r)
	de, _ := loadVersionFromStore(r.cs, d)
	forgedRoot, _ := tree.TriePutAll(r.cs, de.Root, []tree.Binding{{Path: "p", Hash: r.ent(map[string]any{"x": 77})}})
	forged := r.version(forgedRoot, true, de.Parents...)
	for _, v := range []hash.Hash{d, forged} {
		cache := &pfCache{base: map[hash.Hash]hash.Hash{}, checked: map[hash.Hash]bool{}}
		shallow := hidingStore{ContentStore: r.cs, hide: map[hash.Hash]bool{w1: true}}
		if mm := newPfWalk(newScratchContent(shallow), cache).checkHistory(v); mm != nil {
			t.Fatalf("a check short of history refused %s: %+v", v, mm)
		}
		if cache.checked[v] {
			t.Fatal("a check short of history recorded the version as checked")
		}
		mm := newPfWalk(newScratchContent(r.cs), cache).checkHistory(v)
		if (mm != nil) != (v == forged) {
			t.Fatalf("deepened, %s: refusal %+v, want one only for the forged version", v, mm)
		}
	}
}

// writesSlow is writes as the spike computed it before the write-set cache:
// per path, from the roots.
func (w *pfWalk) writesSlow(v hash.Hash, q string) bool {
	e, ok := w.entry(v)
	if !ok || e.Derived {
		return false
	}
	base := w.baseRoot(v)
	if strings.HasPrefix(q, conflictsDir) {
		return w.writesAt(e.Root, base, q)
	}
	if mutPfRecordWrite && w.writesAt(e.Root, base, conflictsDir+q) {
		return true
	}
	if u := w.unitOf(base, q); u != nil {
		for _, m := range u.members {
			if w.writesAt(e.Root, base, m) {
				return true
			}
		}
		return false
	}
	return w.writesAt(e.Root, base, q)
}

// The write-set cache and the paint-down per-path base compute what the
// per-path reading and the whole-set base compute (A-16l-1: a cost change
// may not change a root). Random histories: four peers, six paths, edits,
// deletes, accepts by deleting a record or a copy, and going in.
func TestPerFile_CachedWalkIsTheSameWalk(t *testing.T) {
	for _, strategy := range []string{"keep-both", "manual", "three-way"} {
		for seed := int64(1); seed <= 12; seed++ {
			r := newPfRig(t)
			rng := rand.New(rand.NewSource(seed))
			paths := []string{"a", "b", "c", "d/e", "d/f", "g"}
			base := r.commit(hash.Hash{}, map[string]hash.Hash{"a": r.ent(map[string]any{"k": 0, "x": 0}), mergeRulePath: r.rule(strategy, "three-way-fallthrough")})
			heads := []hash.Hash{base, base, base, base}
			var versions []hash.Hash
			for step := 0; step < 60; step++ {
				i := rng.Intn(4)
				switch rng.Intn(4) {
				case 0, 1:
					set := map[string]hash.Hash{}
					for k := 0; k < 1+rng.Intn(2); k++ {
						p := paths[rng.Intn(len(paths))]
						switch rng.Intn(5) {
						case 0:
							set[p] = hash.Hash{}
						default:
							set[p] = r.ent(map[string]any{"k": rng.Intn(3), "x": rng.Intn(4)})
						}
					}
					if rec := newPfWalk(r.cs, nil); rng.Intn(3) == 0 {
						if open, _ := rec.openAt(heads[i]); len(open) > 0 {
							p := open[rng.Intn(len(open))]
							set[conflictsDir+p] = hash.Hash{}
							if u := rec.unitOf(r.rootOf(heads[i]), p); u != nil && rng.Intn(2) == 0 {
								set[u.members[len(u.members)-1]] = hash.Hash{}
							}
						}
					}
					heads[i] = r.commit(heads[i], set)
				default:
					heads[i] = r.goIn(heads[i], heads[rng.Intn(4)])
				}
				versions = append(versions, heads[i])
			}
			fresh := newPfWalk(r.cs, nil)
			cached := newPfWalk(r.cs, &pfCache{base: map[hash.Hash]hash.Hash{}, checked: map[hash.Hash]bool{}})
			for _, v := range versions {
				var all []string
				if bs, err := tree.CollectAllBindings(r.cs, r.rootOf(v), ""); err == nil {
					for k := range bs {
						all = append(all, k)
					}
				}
				all = append(all, paths...)
				for _, q := range all {
					if a, b := fresh.writesSlow(v, q), cached.writes(v, q); a != b {
						t.Fatalf("%s seed %d: writes(%s, %q): per path %v, write set %v", strategy, seed, v, q, a, b)
					}
				}
			}
			for _, h := range heads {
				for _, q := range paths {
					F, _ := cached.frontier(q, h)
					if len(F) < 2 {
						continue
					}
					a, _ := fresh.perPathBaseSets(q, F)
					b, _ := cached.perPathBase(q, F)
					if len(a) != len(b) {
						t.Fatalf("%s seed %d: base of %q: sets %v, paint %v", strategy, seed, q, a, b)
					}
					for k := range a {
						if a[k] != b[k] {
							t.Fatalf("%s seed %d: base of %q: sets %v, paint %v", strategy, seed, q, a, b)
						}
					}
				}
			}
			if fresh.err != nil || cached.err != nil {
				t.Fatal(fresh.err, cached.err)
			}
		}
	}
}

// G-16j-4's mechanism (go -16-j): a derived version's parents are the cover,
// the writing versions, so a peer that goes in again leaves its previous
// derived head out of the new head's history. Fetch admits a snapshot only
// from a version a reference reaches (A-67), so a follower that read the old
// head is refused it once the remote has moved. 3.21 kept the local head as
// a parent, and the old head stayed reachable.
func TestPerFile_ADerivedHeadIsNoAncestorOfTheNext(t *testing.T) {
	r := newPfRig(t)
	base := r.commit(hash.Hash{}, map[string]hash.Hash{"a": r.ent(map[string]any{"x": 0})})
	A := r.commit(base, map[string]hash.Hash{"a": r.ent(map[string]any{"x": 1})})
	B := r.commit(base, map[string]hash.Hash{"b": r.ent(map[string]any{"x": 2})})
	C := r.commit(base, map[string]hash.Hash{"c": r.ent(map[string]any{"x": 3})})
	d1 := r.goIn(A, B)
	d2 := r.goIn(d1, C)
	w := newPfWalk(r.cs, nil)
	if w.descends(d2, d1) {
		t.Fatal("the next derived head descends from the previous one")
	}
	if e, _ := loadVersionFromStore(r.cs, d2); len(e.Parents) != 3 {
		t.Fatalf("the next derived head has parents %v, want the cover {A, B, C}", e.Parents)
	}
}

// goInOwn is goIn at a peer whose own configuration is own.
func (r *pfRig) goInOwn(local, remote hash.Hash, own pfOwnConfig) hash.Hash {
	r.t.Helper()
	w := newPfWalk(r.cs, r.cache)
	m := w.syncMerge([]hash.Hash{local, remote})
	if w.err != nil || len(m.cover) < 2 {
		r.t.Fatalf("rig: the sync merge: cover %d, %v", len(m.cover), w.err)
	}
	d := r.version(m.root, true, m.cover...)
	if v, ok := w.ownResolutions(d, m.open, own); ok {
		return v
	}
	if w.err != nil {
		r.t.Fatal(w.err)
	}
	return d
}

// §9.3's built-in arm and §11.5's delete arm (rust -18-j §1): a peer's own
// built-in entry decides as the rule record would with it in, and a delete in
// the frontier goes to the peer's own deletion_resolution, never to its
// handler. Mutation mut_ownhandleronly (go before rust -18-j).
func TestPerFile_RevOwnBuiltinAndDeletion(t *testing.T) {
	entry := func(s mergeStrategy) func(string, []string) []ownEntry {
		return func(string, []string) []ownEntry {
			return []ownEntry{{strategyChoice: strategyChoice{strategy: s, handlerPath: "own"}, path: true}}
		}
	}
	t.Run("three-way resolves what manual left open", func(t *testing.T) {
		r := newPfRig(t)
		base := r.commit(hash.Hash{}, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 0, "y": 0}), mergeRulePath: r.rule("manual", "")})
		a := r.commit(base, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 1, "y": 0})})
		b := r.commit(base, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 0, "y": 1})})
		v := r.goInOwn(a, b, pfOwnConfig{entries: entry(strategyThreeWay)})
		ve, _ := loadVersionFromStore(r.cs, v)
		if ve.Derived || r.record(v, "p") != nil || r.at(v, "p") != r.ent(map[string]any{"x": 1, "y": 1}) {
			t.Fatalf("a peer's own three-way did not resolve p by fields: derived %v, open %v", ve.Derived, r.record(v, "p") != nil)
		}
	})
	t.Run("source-wins has no side and leaves it open", func(t *testing.T) {
		r := newPfRig(t)
		base := r.commit(hash.Hash{}, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 0}), mergeRulePath: r.rule("manual", "")})
		a := r.commit(base, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 1})})
		b := r.commit(base, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 2})})
		if v := r.goInOwn(a, b, pfOwnConfig{entries: entry(strategySourceWins)}); r.record(v, "p") == nil {
			t.Fatal("a peer's own source-wins decided a going-in, which has no side (§10.2)")
		}
	})
	t.Run("a delete goes to deletion_resolution, never the handler", func(t *testing.T) {
		r := newPfRig(t)
		base := r.commit(hash.Hash{}, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 0}), mergeRulePath: r.rule("three-way", "three-way-fallthrough")})
		a := r.commit(base, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 1})})
		b := r.commit(base, map[string]hash.Hash{"p": {}})
		calls := 0
		v := r.goInOwn(a, b, pfOwnConfig{
			entries:  entry(strategyHandler),
			deletion: func(string) (string, bool) { return "deletion-wins", true },
			resolve: func(string, string, hash.Hash, hash.Hash, hash.Hash) (hash.Hash, ownAnswer) {
				calls++
				return hash.Hash{}, ownNext
			},
		})
		if calls != 0 {
			t.Fatalf("a frontier holding a delete was handed to the handler (%d calls)", calls)
		}
		if r.record(v, "p") != nil || !r.at(v, "p").IsZero() {
			t.Fatalf("the peer's own deletion-wins did not decide p: open %v, binds %s", r.record(v, "p") != nil, r.at(v, "p"))
		}
	})
	t.Run("no configuration is no resolution", func(t *testing.T) {
		r := newPfRig(t)
		base := r.commit(hash.Hash{}, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 0, "y": 0}), mergeRulePath: r.rule("manual", "")})
		a := r.commit(base, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 1, "y": 0})})
		b := r.commit(base, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 0, "y": 1})})
		none := func(string, []string) []ownEntry { return nil }
		if v := r.goInOwn(a, b, pfOwnConfig{entries: none}); r.record(v, "p") == nil {
			t.Fatal("with nothing configured the peer resolved p: the default three-way is no configuration (§9.3)")
		}
	})
}
