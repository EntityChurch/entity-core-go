package revision

// The per-file DRAFT 2 rows (§8, §9.7), in process, on the spike's model
// (perfile.go). They build histories by hand and read the sync merge
// directly, so they run in every build; the many-peer rows need
// -tags spike_perfile.

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

type pfRig struct {
	t     *testing.T
	cs    *store.MemoryContentStore
	cache *pfCache
}

func newPfRig(t *testing.T) *pfRig {
	return &pfRig{t: t, cs: store.NewMemoryContentStore(),
		cache: &pfCache{base: map[hash.Hash]hash.Hash{}, checked: map[hash.Hash]bool{}}}
}

func (r *pfRig) ent(data map[string]any) hash.Hash {
	r.t.Helper()
	raw, err := ecf.Encode(data)
	if err != nil {
		r.t.Fatal(err)
	}
	e, err := entity.NewEntity("test/record", cbor.RawMessage(raw))
	if err != nil {
		r.t.Fatal(err)
	}
	h, err := r.cs.Put(e)
	if err != nil {
		r.t.Fatal(err)
	}
	return h
}

func (r *pfRig) rule(strategy, dr string) hash.Hash {
	r.t.Helper()
	m := map[string]any{"pattern": "*", "strategy": strategy}
	if dr != "" {
		m["deletion_resolution"] = dr
	}
	raw, _ := ecf.Encode(map[string]any{"rules": []any{m}})
	e, _ := entity.NewEntity(types.TypeRevisionMergeRule, cbor.RawMessage(raw))
	h, _ := r.cs.Put(e)
	return h
}

func (r *pfRig) root(b map[string]hash.Hash) hash.Hash {
	r.t.Helper()
	var bs []tree.Binding
	for k, v := range b {
		bs = append(bs, tree.Binding{Path: k, Hash: v})
	}
	root, err := tree.BuildTrie(r.cs, bs)
	if err != nil {
		r.t.Fatal(err)
	}
	return root
}

func (r *pfRig) version(root hash.Hash, derived bool, parents ...hash.Hash) hash.Hash {
	r.t.Helper()
	e, err := types.RevisionEntryData{Root: root, Parents: tree.SortedParents(parents), Derived: derived}.ToEntity()
	if err != nil {
		r.t.Fatal(err)
	}
	h, _ := r.cs.Put(e)
	return h
}

// commit is a one-parent writing version: parent's tree with set applied
// (zero: the deletion marker), and §4's writer rule.
func (r *pfRig) commit(parent hash.Hash, set map[string]hash.Hash) hash.Hash {
	r.t.Helper()
	var proot hash.Hash
	if !parent.IsZero() {
		pe, _ := loadVersionFromStore(r.cs, parent)
		proot = pe.Root
	}
	var bs []tree.Binding
	for k, v := range set {
		if v.IsZero() {
			v = types.CanonicalDeletionMarkerHash()
		}
		bs = append(bs, tree.Binding{Path: k, Hash: v})
	}
	_ = putMarker(r.cs, bs)
	root, err := tree.TriePutAll(r.cs, proot, bs)
	if err != nil {
		r.t.Fatal(err)
	}
	if !parent.IsZero() {
		if root, _, _, err = writerRecords(r.cs, proot, root); err != nil {
			r.t.Fatal(err)
		}
		return r.version(root, false, parent)
	}
	return r.version(root, false)
}

// goIn is a peer at local going in to remote: the version it ends on.
func (r *pfRig) goIn(local, remote hash.Hash) hash.Hash {
	r.t.Helper()
	w := newPfWalk(r.cs, r.cache)
	switch {
	case local == remote || w.descends(local, remote):
		return local
	case w.descends(remote, local):
		return remote
	}
	m := w.syncMerge([]hash.Hash{local, remote})
	if w.err != nil {
		r.t.Fatal(w.err)
	}
	if len(m.cover) == 1 {
		return m.cover[0]
	}
	return r.version(m.root, true, m.cover...)
}

func (r *pfRig) at(v hash.Hash, path string) hash.Hash {
	e, _ := loadVersionFromStore(r.cs, v)
	return newPfWalk(r.cs, nil).at(e.Root, path)
}

func (r *pfRig) record(v hash.Hash, path string) *FrontierConflict {
	e, _ := loadVersionFromStore(r.cs, v)
	return newPfWalk(r.cs, nil).record(e.Root, path)
}

func (r *pfRig) recordNames(v hash.Hash, path string, ents ...hash.Hash) {
	r.t.Helper()
	rec := r.record(v, path)
	if rec == nil {
		r.t.Fatalf("no record at %s", path)
	}
	if len(rec.Frontier) != len(ents) {
		r.t.Fatalf("record at %s names %d writes, want %d", path, len(rec.Frontier), len(ents))
	}
	for _, e := range ents {
		if !rec.Names(e) {
			r.t.Fatalf("record at %s does not name %s", path, e)
		}
	}
}

// REV-SYNC-ORDER-FREE: three writers write one path concurrently; their
// heads merged in every bracketing give one version hash and one record
// naming all three.
func TestPerFile_RevSyncOrderFree(t *testing.T) {
	r := newPfRig(t)
	rule := r.rule("manual", "")
	base := r.commit(hash.Hash{}, map[string]hash.Hash{"doc": r.ent(map[string]any{"v": 0}), mergeRulePath: rule})
	e1, e2, e3 := r.ent(map[string]any{"v": 1}), r.ent(map[string]any{"v": 2}), r.ent(map[string]any{"v": 3})
	w1 := r.commit(base, map[string]hash.Hash{"doc": e1})
	w2 := r.commit(base, map[string]hash.Hash{"doc": e2})
	w3 := r.commit(base, map[string]hash.Hash{"doc": e3})
	ws := []hash.Hash{w1, w2, w3}
	var got []hash.Hash
	for _, o := range [][3]int{{0, 1, 2}, {0, 2, 1}, {1, 2, 0}, {1, 0, 2}, {2, 0, 1}, {2, 1, 0}} {
		a, b, c := ws[o[0]], ws[o[1]], ws[o[2]]
		got = append(got, r.goIn(r.goIn(a, b), c)) // (a b) c
		got = append(got, r.goIn(c, r.goIn(a, b))) // c (a b)
		got = append(got, r.goIn(r.goIn(a, r.goIn(b, c)), r.goIn(a, c)))
	}
	for _, g := range got[1:] {
		if g != got[0] {
			t.Fatalf("two bracketings name two versions: %s, %s", got[0], g)
		}
	}
	r.recordNames(got[0], "doc", e1, e2, e3)
	if r.at(got[0], "doc").IsZero() {
		t.Fatal("an open conflict shows nothing at the path")
	}
}

// The S14/manual shape in miniature: two writers each write one path twice,
// meeting between. The newest save of each is at the path or in the record,
// and nothing older is named (go -16-h §3's three mechanisms).
func TestPerFile_ManualKeepsTheNewestSaves(t *testing.T) {
	r := newPfRig(t)
	rule := r.rule("manual", "")
	base := r.commit(hash.Hash{}, map[string]hash.Hash{mergeRulePath: rule})
	a1 := r.commit(base, map[string]hash.Hash{"s": r.ent(map[string]any{"a": 1})})
	b1 := r.commit(base, map[string]hash.Hash{"s": r.ent(map[string]any{"b": 1})})
	m := r.goIn(a1, b1) // both see the first conflict
	a2e, b2e := r.ent(map[string]any{"a": 2}), r.ent(map[string]any{"b": 2})
	a2 := r.commit(m, map[string]hash.Hash{"s": a2e})
	b2 := r.commit(r.goIn(b1, a1), map[string]hash.Hash{"s": b2e})
	if r.record(a2, "s") != nil {
		t.Fatal("a write to a conflicted path kept the record (§4's writer rule)")
	}
	// A peer that only syncs, meeting the writers in either order.
	x := r.goIn(r.goIn(m, a2), b2)
	y := r.goIn(r.goIn(m, b2), a2)
	if x != y {
		t.Fatalf("one set of writes, two versions: %s, %s", x, y)
	}
	r.recordNames(x, "s", a2e, b2e)
}

// REV-NO-SPURIOUS-CONFLICT: FOLLOWING G-16a-1's criss-cross. R binds doc;
// P writes x, Q writes y; two heads each go in to P and Q with other
// changes (two versions, each showing the conflict alike), and a later edit
// on one side writes x'. Going in: x' bound, no record, no copy.
func TestPerFile_RevNoSpuriousConflict(t *testing.T) {
	r := newPfRig(t)
	rule := r.rule("keep-both", "")
	base := r.commit(hash.Hash{}, map[string]hash.Hash{"doc": r.ent(map[string]any{"x": 0}), mergeRulePath: rule})
	x, y := r.ent(map[string]any{"x": 1}), r.ent(map[string]any{"x": 2})
	p := r.commit(base, map[string]hash.Hash{"doc": x})
	q := r.commit(base, map[string]hash.Hash{"doc": y})
	o1 := r.commit(base, map[string]hash.Hash{"o1": r.ent(map[string]any{"o": 1})})
	o2 := r.commit(base, map[string]hash.Hash{"o2": r.ent(map[string]any{"o": 2})})
	h1 := r.goIn(r.goIn(p, q), o1)
	h2 := r.goIn(r.goIn(q, p), o2)
	if h1 == h2 || r.record(h1, "doc") == nil || r.record(h2, "doc") == nil {
		t.Fatal("the two heads are not two versions each showing the conflict")
	}
	later := r.ent(map[string]any{"x": 99})
	l := r.commit(h1, map[string]hash.Hash{"doc": later})
	for _, got := range []hash.Hash{r.goIn(l, h2), r.goIn(h2, l)} {
		if r.at(got, "doc") != later {
			t.Fatalf("doc binds %s, want the later edit", r.at(got, "doc"))
		}
		if r.record(got, "doc") != nil {
			t.Fatal("a record where one write supersedes every other")
		}
		// The copy the later edit left is the person's own file (§4); no
		// other copy is made.
		for _, e := range []hash.Hash{x, y, later} {
			if r.at(got, keepBothName("doc", e)) != r.at(l, keepBothName("doc", e)) {
				t.Fatal("a kept copy the later edit did not leave")
			}
		}
	}
}

// REV-RESOLVE-BY-ACCEPT, REV-RESOLVE-TWICE, REV-DERIVED-WRITES-NOTHING.
func TestPerFile_ResolveByWriting(t *testing.T) {
	r := newPfRig(t)
	rule := r.rule("keep-both", "")
	base := r.commit(hash.Hash{}, map[string]hash.Hash{"doc": r.ent(map[string]any{"x": 0}), mergeRulePath: rule})
	e1, e2 := r.ent(map[string]any{"x": 1}), r.ent(map[string]any{"x": 2})
	w1 := r.commit(base, map[string]hash.Hash{"doc": e1})
	w2 := r.commit(base, map[string]hash.Hash{"doc": e2})
	d := r.goIn(w1, w2)
	shown := r.at(d, "doc")
	other := e1
	if shown == e1 {
		other = e2
	}
	copyPath := keepBothName("doc", other)
	if r.at(d, copyPath) != other {
		t.Fatal("keep-both kept no copy")
	}
	// A commit elsewhere leaves the conflict open (REV-DERIVED-WRITES-NOTHING).
	elsewhere := r.commit(d, map[string]hash.Hash{"other": r.ent(map[string]any{"o": 1})})
	if r.goIn(elsewhere, w1) != elsewhere || r.record(elsewhere, "doc") == nil {
		t.Fatal("a commit that does not touch the unit closed its conflict")
	}
	// Accept: delete the copy. Closed at a peer that receives it.
	accept := r.commit(d, map[string]hash.Hash{copyPath: {}})
	if r.record(accept, "doc") != nil {
		t.Fatal("deleting the kept copy left the record")
	}
	third := r.goIn(r.goIn(w2, w1), accept)
	if r.record(third, "doc") != nil || r.at(third, "doc") != shown {
		t.Fatal("the acceptance did not close the conflict at another peer")
	}
	// Twice: two people resolve differently, a new conflict between them.
	r1e, r2e := r.ent(map[string]any{"x": 11}), r.ent(map[string]any{"x": 22})
	r1 := r.commit(d, map[string]hash.Hash{"doc": r1e, copyPath: {}})
	r2 := r.commit(d, map[string]hash.Hash{"doc": r2e, copyPath: {}})
	got := r.goIn(r1, r2)
	r.recordNames(got, "doc", r1e, r2e)
}

// REV-FIELD-MERGE-N: three concurrent writes to one record, each changing a
// different key, under the default rule: one entity holding all three, no
// record, in every order. Two changing one key two ways: open.
func TestPerFile_RevFieldMergeN(t *testing.T) {
	r := newPfRig(t)
	base := r.commit(hash.Hash{}, map[string]hash.Hash{"doc": r.ent(map[string]any{"a": 0, "b": 0, "c": 0})})
	wa := r.commit(base, map[string]hash.Hash{"doc": r.ent(map[string]any{"a": 1, "b": 0, "c": 0})})
	wb := r.commit(base, map[string]hash.Hash{"doc": r.ent(map[string]any{"a": 0, "b": 1, "c": 0})})
	wc := r.commit(base, map[string]hash.Hash{"doc": r.ent(map[string]any{"a": 0, "b": 0, "c": 1})})
	want := r.ent(map[string]any{"a": 1, "b": 1, "c": 1})
	for _, g := range []hash.Hash{r.goIn(r.goIn(wa, wb), wc), r.goIn(wc, r.goIn(wb, wa)), r.goIn(r.goIn(wa, wc), r.goIn(wb, wc))} {
		if r.at(g, "doc") != want || r.record(g, "doc") != nil {
			t.Fatalf("doc binds %s, want every key's change and no record", r.at(g, "doc"))
		}
	}
	wa2 := r.commit(base, map[string]hash.Hash{"doc": r.ent(map[string]any{"a": 2, "b": 0, "c": 0})})
	if r.record(r.goIn(wa, wa2), "doc") == nil {
		t.Fatal("one key changed two ways merged with no record")
	}
}

// REV-DERIVED-MISMATCH-REFUSED: a derived version whose root binds the
// deletion marker at p where the sync merge binds the edit and a record is
// refused, naming the version and p.
func TestPerFile_RevDerivedMismatchRefused(t *testing.T) {
	r := newPfRig(t)
	base := r.commit(hash.Hash{}, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 0}), mergeRulePath: r.rule("manual", "three-way-fallthrough")})
	edit := r.commit(base, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 1})})
	del := r.commit(base, map[string]hash.Hash{"p": {}})
	good := r.goIn(edit, del)
	ge, _ := loadVersionFromStore(r.cs, good)
	if !ge.Derived || r.record(good, "p") == nil {
		t.Fatal("the honest sync merge is not marked, or recorded nothing")
	}
	_ = putMarker(r.cs, []tree.Binding{{Hash: types.CanonicalDeletionMarkerHash()}})
	forged, _ := tree.TriePutAll(r.cs, ge.Root, []tree.Binding{
		{Path: "p", Hash: types.CanonicalDeletionMarkerHash()},
		{Path: conflictsDir + "p", Hash: types.CanonicalDeletionMarkerHash()},
	})
	bad := r.version(forged, true, edit, del)
	w := newPfWalk(newScratchContent(r.cs), &pfCache{base: map[hash.Hash]hash.Hash{}, checked: map[hash.Hash]bool{}})
	mm := w.checkHistory(bad)
	if mm == nil || mm.version != bad || (mm.path != "p" && mm.path != conflictsDir+"p") {
		t.Fatalf("the forged derived version was not refused at p: %+v", mm)
	}
	if mm := newPfWalk(newScratchContent(r.cs), nil).checkHistory(good); mm != nil {
		t.Fatalf("the honest one was refused: %+v", mm)
	}
	// G-16g-4: parents that are not a cover.
	nc := r.version(ge.Root, true, base, edit)
	if mm := newPfWalk(newScratchContent(r.cs), nil).checkHistory(nc); mm == nil {
		t.Fatal("a derived version whose parents are not a cover passed")
	}
}

// REV-PRESERVE-ON-CONFLICT: an edit against a delete under
// preserve-on-conflict is the edit, no record; under three-way-fallthrough
// with manual, the edit shown and a record naming both.
func TestPerFile_RevPreserveOnConflict(t *testing.T) {
	for _, tc := range []struct {
		dr     string
		record bool
	}{{"preserve-on-conflict", false}, {"three-way-fallthrough", true}} {
		r := newPfRig(t)
		base := r.commit(hash.Hash{}, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 0}), mergeRulePath: r.rule("manual", tc.dr)})
		e := r.ent(map[string]any{"x": 1})
		got := r.goIn(r.commit(base, map[string]hash.Hash{"p": e}), r.commit(base, map[string]hash.Hash{"p": {}}))
		if r.at(got, "p") != e {
			t.Fatalf("%s: p binds %s, want the edit", tc.dr, r.at(got, "p"))
		}
		if (r.record(got, "p") != nil) != tc.record {
			t.Fatalf("%s: record present %v, want %v", tc.dr, r.record(got, "p") != nil, tc.record)
		}
	}
}

// goInWith is goIn at a peer whose own configuration resolves as res.
func (r *pfRig) goInWith(local, remote hash.Hash, res pfResolver) hash.Hash {
	r.t.Helper()
	w := newPfWalk(r.cs, r.cache)
	switch {
	case local == remote || w.descends(local, remote):
		return local
	case w.descends(remote, local):
		return remote
	}
	m := w.syncMerge([]hash.Hash{local, remote})
	if w.err != nil {
		r.t.Fatal(w.err)
	}
	if len(m.cover) == 1 {
		return m.cover[0]
	}
	d := r.version(m.root, true, m.cover...)
	if v, ok := w.ownResolutions(d, m.open, handlerOwn(res)); ok {
		return v
	}
	if w.err != nil {
		r.t.Fatal(w.err)
	}
	return d
}

// REV-OWN-HANDLER-WRITES: P's handler resolves p, Q has none. P's head is a
// write on top of the derived version; Q shows p open until P's version
// arrives, then closed; another path syncs at Q throughout.
func TestPerFile_RevOwnHandlerWrites(t *testing.T) {
	r := newPfRig(t)
	base := r.commit(hash.Hash{}, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 0}), mergeRulePath: r.rule("manual", "")})
	e1, e2 := r.ent(map[string]any{"x": 1}), r.ent(map[string]any{"x": 2})
	merged := r.ent(map[string]any{"x": 3})
	w1 := r.commit(base, map[string]hash.Hash{"p": e1})
	w2 := r.commit(base, map[string]hash.Hash{"p": e2, "other": r.ent(map[string]any{"o": 1})})
	pHandler := func(string, hash.Hash, hash.Hash, hash.Hash) (hash.Hash, bool) { return merged, true }
	P := r.goInWith(w1, w2, pHandler)
	pe, _ := loadVersionFromStore(r.cs, P)
	if pe.Derived || len(pe.Parents) != 1 || r.at(P, "p") != merged || r.record(P, "p") != nil {
		t.Fatal("P's resolution is not a write on top of the derived version")
	}
	if d, _ := loadVersionFromStore(r.cs, pe.Parents[0]); !d.Derived {
		t.Fatal("P's resolution does not sit on the derived version")
	}
	Q := r.goInWith(w2, w1, nil)
	if r.record(Q, "p") == nil || r.at(Q, "other").IsZero() {
		t.Fatal("Q, without the handler, does not show p open and other synced")
	}
	Q2 := r.goInWith(Q, P, nil)
	if r.at(Q2, "p") != merged || r.record(Q2, "p") != nil {
		t.Fatal("P's resolution did not close the conflict at Q")
	}
}

// REV-OWN-HANDLERS-DISAGREE-ENDS (go -16-g G-16g-1): P's handler always
// resolves p to e1', Q's to e2'. Connected, each going in after each move of
// the other's head, the heads settle on one version within two going-ins
// each, p open with both resolutions in its record. Mutation: a
// configuration that resolves any open frontier never settles.
func TestPerFile_RevOwnHandlersDisagreeEnds(t *testing.T) {
	r := newPfRig(t)
	base := r.commit(hash.Hash{}, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 0}), mergeRulePath: r.rule("manual", "")})
	// Three concurrent edits; P first meets A and B, Q meets A and C, so the
	// two resolutions share one base (A) and G-16g-2's |B| <= 1 alone does
	// not stop the next round.
	a := r.commit(base, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 1})})
	b := r.commit(base, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 2})})
	c := r.commit(base, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 3})})
	n := 0
	fixed := func(v int) pfResolver {
		return func(string, hash.Hash, hash.Hash, hash.Hash) (hash.Hash, bool) {
			n++
			return r.ent(map[string]any{"x": v, "round": n}), true // a new write each time it runs
		}
	}
	resP, resQ := fixed(10), fixed(20)
	P, Q := r.goInWith(a, b, resP), r.goInWith(a, c, resQ)
	for i := 0; i < 6 && P != Q; i++ {
		P = r.goInWith(P, Q, resP)
		Q = r.goInWith(Q, P, resQ)
	}
	if P != Q {
		t.Fatalf("two handlers that disagree never settle (%d resolutions minted)", n)
	}
	if n != 2 {
		t.Fatalf("%d resolutions minted, want one per peer", n)
	}
	rec := r.record(P, "p")
	if rec == nil || len(rec.Frontier) != 2 {
		t.Fatal("the two resolutions are not left open for a person")
	}
}

// pfResolver is a peer's own handler at an open path (§9.3, §10.2): the
// entity it resolves (base, local, remote) to, or false.
type pfResolver func(path string, base, local, remote hash.Hash) (hash.Hash, bool)

// handlerOwn is a configuration whose every path names one handler, resolved
// by res.
func handlerOwn(res pfResolver) pfOwnConfig {
	if res == nil {
		return pfOwnConfig{}
	}
	return pfOwnConfig{
		entries: func(string, []string) []ownEntry {
			return []ownEntry{{strategyChoice: strategyChoice{strategy: strategyHandler, handlerPath: "own"}, path: true}}
		},
		resolve: func(p, _ string, b, l, r hash.Hash) (hash.Hash, ownAnswer) {
			if h, ok := res(p, b, l, r); ok {
				return h, ownDecides
			}
			return hash.Hash{}, ownNext // a served handler that returns none
		},
	}
}
