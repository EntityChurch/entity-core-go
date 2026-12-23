package revision

import (
	"context"
	"fmt"
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// dagRig builds version entries with given parents. Roots are distinct
// placeholder hashes: the merge base and the relationship walk read only the
// version DAG, never a trie.
type dagRig struct {
	cs   store.ContentStore
	salt int
}

func newDagRig() *dagRig { return &dagRig{cs: store.NewMemoryContentStore()} }

// version makes a version with these parents; held=false computes its hash
// without storing it, as a version past a shallow boundary.
func (r *dagRig) version(t *testing.T, held bool, parents ...hash.Hash) hash.Hash {
	t.Helper()
	r.salt++
	root, err := entity.NewEntity("test/root", []byte(fmt.Sprintf("\x63%03d", r.salt%1000)))
	if err != nil {
		t.Fatal(err)
	}
	ent, err := types.RevisionEntryData{Root: root.ContentHash, Parents: parents}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if held {
		if _, err := r.cs.Put(ent); err != nil {
			t.Fatal(err)
		}
	}
	return ent.ContentHash
}

// versionOrdered makes a held version with these parents whose hash sorts
// after (or, before=true, before) other.
func (r *dagRig) versionOrdered(t *testing.T, other hash.Hash, before bool, parents ...hash.Hash) hash.Hash {
	t.Helper()
	for i := 0; i < 200; i++ {
		r.salt++
		root, _ := entity.NewEntity("test/root", []byte(fmt.Sprintf("\x63%03d", r.salt%1000)))
		ent, _ := types.RevisionEntryData{Root: root.ContentHash, Parents: parents}.ToEntity()
		if hashLess(ent.ContentHash, other) == before {
			if _, err := r.cs.Put(ent); err != nil {
				t.Fatal(err)
			}
			return ent.ContentHash
		}
	}
	t.Fatal("no ordering found")
	return hash.Hash{}
}

// one is the merge base where M has one member; zero otherwise.
func (b baseAnswer) one() hash.Hash {
	if len(b.members) == 1 {
		return b.members[0]
	}
	return hash.Hash{}
}

// REV-CRISS-CROSS (FOLLOWING R-3 §3.3): two maximal common ancestors are M,
// from either side, whatever the walk meets first. Since Am. 11 §22.4 they
// merge into a virtual base (virtual_base_test.go); the walk names both.
func TestMergeBase_CrissCrossNamesBothMaximal(t *testing.T) {
	r := newDagRig()
	root := r.version(t, true)
	x := r.version(t, true, root)
	y := r.version(t, true, root)
	m1 := r.version(t, true, x, y)
	m2 := r.version(t, true, y, x)
	a := r.version(t, true, m1)
	b := r.version(t, true, m2)
	want := tree.SortedParents([]hash.Hash{x, y})
	for _, pair := range [][2]hash.Hash{{a, b}, {b, a}, {m1, m2}, {m2, m1}} {
		ba := mergeBase(r.cs, pair[0], pair[1])
		if !ba.shallow.IsZero() || len(ba.members) != 2 || ba.members[0] != want[0] || ba.members[1] != want[1] {
			t.Fatalf("mergeBase = %+v; want M = %v, both maximal common ancestors, sorted", ba, want)
		}
	}
}

// A common ancestor that is an ancestor of another common ancestor is never
// the base, even where a walk meets it first.
func TestMergeBase_NeverANonMaximalCommonAncestor(t *testing.T) {
	r := newDagRig()
	root := r.version(t, true)
	c := r.version(t, true, root)
	// a reaches root in one step and c in one; b reaches c in four.
	b1 := r.version(t, true, c)
	b2 := r.version(t, true, b1)
	b3 := r.version(t, true, b2)
	b := r.version(t, true, b3)
	a := r.version(t, true, root, c)
	for _, pair := range [][2]hash.Hash{{a, b}, {b, a}} {
		if ba := mergeBase(r.cs, pair[0], pair[1]); ba.one() != c || !ba.shallow.IsZero() {
			t.Fatalf("mergeBase = %+v; want %s (root is below it)", ba, c)
		}
	}
}

// Independent histories, walked completely, have no base and no shallow.
func TestMergeBase_IndependentHistories(t *testing.T) {
	r := newDagRig()
	a := r.version(t, true, r.version(t, true))
	b := r.version(t, true, r.version(t, true))
	if ba := mergeBase(r.cs, a, b); !ba.one().IsZero() || !ba.shallow.IsZero() {
		t.Fatalf("mergeBase = %+v; want neither base nor shallow", ba)
	}
	if rel, sv := checkRelationship(r.cs, a, b); rel != relDiverged || !sv.IsZero() {
		t.Fatalf("relationship = %q %s; independent histories walked completely are diverged", rel, sv)
	}
}

// A boundary outside C decides: a shallow fetch of the remote side.
// Control: the same shape held → the base is root.
func TestMergeBase_ABoundaryOutsideTheCommonSetDecides(t *testing.T) {
	for _, holdMid := range []bool{false, true} {
		r := newDagRig()
		root := r.version(t, true)
		mine := r.version(t, true, root)
		mid := r.version(t, holdMid, root)
		theirs := r.version(t, true, mid)
		for _, pair := range [][2]hash.Hash{{mine, theirs}, {theirs, mine}} {
			ba := mergeBase(r.cs, pair[0], pair[1])
			switch {
			case !holdMid && ba.shallow != theirs:
				t.Fatalf("mergeBase = %+v; want shallow %s, the version whose parent is not held", ba, theirs)
			case holdMid && (ba.one() != root || !ba.shallow.IsZero()):
				t.Fatalf("control: mergeBase = %+v; want base %s", ba, root)
			}
		}
	}
}

// REV-SHALLOW-COMMON-1 (FOLLOWING Am. 2 §12.1): heads a → {B, P} and
// b → {B, Q}, with B → Y1 → (not held) → z, P → z and Q → z, built so that z
// sorts before B. The held maximal set is {B, z}; the DAG's is {B}. Y1 is in C
// and z is neither Y1 nor its held descendant, so Y1 decides: 409, version Y1.
func TestMergeBase_ACommonBoundaryThatMayHideAnAncestorDecides(t *testing.T) {
	build := func(t *testing.T, holdX bool) (r *dagRig, a, b, bb, y1, z hash.Hash) {
		r = newDagRig()
		z = r.version(t, true)
		x := r.version(t, holdX, z)
		y1 = r.version(t, true, x)
		bb = r.versionOrdered(t, z, false, y1) // z sorts before B
		p := r.version(t, true, z)
		q := r.version(t, true, z)
		a = r.version(t, true, bb, p)
		b = r.version(t, true, bb, q)
		return
	}
	r, a, b, bb, y1, z := build(t, false)
	if !hashLess(z, bb) {
		t.Fatal("rig: z must sort before B")
	}
	for _, pair := range [][2]hash.Hash{{a, b}, {b, a}} {
		if ba := mergeBase(r.cs, pair[0], pair[1]); ba.shallow != y1 {
			t.Fatalf("mergeBase = %+v; want shallow %s (Y1)", ba, y1)
		}
	}
	// Control: Y1's parent held → base B at both orders.
	r, a, b, bb, _, _ = build(t, true)
	for _, pair := range [][2]hash.Hash{{a, b}, {b, a}} {
		if ba := mergeBase(r.cs, pair[0], pair[1]); ba.one() != bb || !ba.shallow.IsZero() {
			t.Fatalf("control: mergeBase = %+v; want base %s (B)", ba, bb)
		}
	}
}

// Second control of REV-SHALLOW-COMMON-1: a boundary below B only, with B the
// sole held maximal member, decides nothing and is never named.
func TestMergeBase_ABoundaryBelowTheBaseDecidesNothing(t *testing.T) {
	r := newDagRig()
	hidden := r.version(t, false)
	low := r.version(t, true, hidden)
	bb := r.version(t, true, low)
	a := r.version(t, true, bb)
	b := r.version(t, true, bb)
	if ba := mergeBase(r.cs, a, b); ba.one() != bb || !ba.shallow.IsZero() {
		t.Fatalf("mergeBase = %+v; want base %s and nothing named", ba, bb)
	}
}

// REV-SHALLOW-RELATION-1 (FOLLOWING Am. 4 §14.1), at the walk: a follower
// two versions behind holds only the remote's newest → no answer, naming it.
// Control: the history held → behind.
func TestCheckRelationship_ShallowBehindIsNoAnswer(t *testing.T) {
	r := newDagRig()
	head := r.version(t, true, r.version(t, true))
	mid := r.version(t, false, head)
	newest := r.version(t, true, mid)
	if rel, sv := checkRelationship(r.cs, head, newest); rel != "" || sv != newest {
		t.Fatalf("relationship = %q %s; want no answer naming %s", rel, sv, newest)
	}

	r2 := newDagRig()
	h2 := r2.version(t, true, r2.version(t, true))
	n2 := r2.version(t, true, r2.version(t, true, h2))
	if rel, sv := checkRelationship(r2.cs, h2, n2); rel != relBehind || !sv.IsZero() {
		t.Fatalf("control: relationship = %q %s; want behind", rel, sv)
	}
}

// REV-SHALLOW-RELATION-2: a follower whose head descends from the remote
// pointer, its own history below the pointer not held → ahead. A found answer
// is never refused.
func TestCheckRelationship_AFoundAnswerIsNeverRefused(t *testing.T) {
	r := newDagRig()
	hidden := r.version(t, false)
	ptr := r.version(t, true, hidden)
	head := r.version(t, true, r.version(t, true, ptr))
	if rel, sv := checkRelationship(r.cs, head, ptr); rel != relAhead || !sv.IsZero() {
		t.Fatalf("relationship = %q %s; want ahead", rel, sv)
	}
	if rel, sv := checkRelationship(r.cs, ptr, head); rel != relBehind || !sv.IsZero() {
		t.Fatalf("relationship = %q %s; want behind", rel, sv)
	}
}

// REV-SHALLOW-RELATION-3 (FOLLOWING Am. 6 §16.2), at the walk: two diverged
// heads over a common X whose parent is not held. Both walks reach X, so it
// hides neither head → diverged, and the base is X. Control: a boundary only
// one walk reaches → no answer, naming it.
func TestCheckRelationship_ABoundaryBothWalksReachHidesNeitherHead(t *testing.T) {
	r := newDagRig()
	x := r.version(t, true, r.version(t, false))
	a := r.version(t, true, x)
	b := r.version(t, true, x)
	for _, pair := range [][2]hash.Hash{{a, b}, {b, a}} {
		if rel, sv := checkRelationship(r.cs, pair[0], pair[1]); rel != relDiverged || !sv.IsZero() {
			t.Fatalf("relationship = %q %s; want diverged: X is reached by both walks", rel, sv)
		}
		if ba := mergeBase(r.cs, pair[0], pair[1]); ba.one() != x || !ba.shallow.IsZero() {
			t.Fatalf("mergeBase = %+v; want base %s (X)", ba, x)
		}
	}

	// Control: b's side reaches its own boundary y, which a's walk never
	// reaches; b could lie behind it, so there is no answer.
	r2 := newDagRig()
	x2 := r2.version(t, true, r2.version(t, false))
	a2 := r2.version(t, true, x2)
	y := r2.version(t, true, r2.version(t, false))
	b2 := r2.version(t, true, x2, y)
	for _, pair := range [][2]hash.Hash{{a2, b2}, {b2, a2}} {
		if rel, sv := checkRelationship(r2.cs, pair[0], pair[1]); rel != "" || sv != y {
			t.Fatalf("control: relationship = %q %s; want no answer naming %s (y)", rel, sv, y)
		}
	}
}

// REV-SHALLOW-REFUSES at the handler: a bare merge and find-ancestor each
// answer 409 shallow_history naming the boundary, never a guess. status walks
// nothing and answers 200 at the same state (FOLLOWING Am. 6 §16.1).
func TestShallowHistory_MergeFindAncestorAndStatusRefuse(t *testing.T) {
	h := NewHandler()
	hctx := newTestContext()
	ph := testPH(hctx, "data/")

	storeEntity(t, hctx, "data/f", "test/document", map[string]string{"v": "base"})
	resp, _ := h.Handle(context.Background(), makeRequest(t, hctx, "commit", types.RevisionCommitParamsData{Prefix: "data/"}))
	base, _ := types.RevisionCommitResultDataFromEntity(resp.Result)
	storeEntity(t, hctx, "data/f", "test/document", map[string]string{"v": "mine"})
	resp, _ = h.Handle(context.Background(), makeRequest(t, hctx, "commit", types.RevisionCommitParamsData{Prefix: "data/"}))
	mine, _ := types.RevisionCommitResultDataFromEntity(resp.Result)

	// The remote's newest is held; its parent, a child of base, is not.
	baseVer, _ := loadVersion(hctx, base.Version)
	hiddenEnt, _ := types.RevisionEntryData{Root: baseVer.Root, Parents: []hash.Hash{base.Version}}.ToEntity()
	newestEnt, _ := types.RevisionEntryData{Root: baseVer.Root, Parents: []hash.Hash{hiddenEnt.ContentHash}}.ToEntity()
	hctx.Store.Put(newestEnt)
	newest := newestEnt.ContentHash
	remote := "12D3KooWHQwz7jwwmDgN1W4Fp7JdbwLuFdVr6KQo9ZcqjXrmbHHa"
	hctx.LocationIndex.Set(remotePath(ph, remote), newest)

	want := func(op string, resp *handler.Response) {
		t.Helper()
		if v, ok := shallowVersion(resp); !ok || v != newest {
			ed, _ := types.ErrorDataFromEntity(resp.Result)
			t.Fatalf("%s: %d %+v; want 409 shallow_history version %s", op, resp.Status, ed, newest)
		}
	}
	resp, _ = h.Handle(context.Background(), makeRequest(t, hctx, "merge", types.RevisionMergeParamsData{Prefix: "data/", RemoteVersion: newest}))
	want("merge", resp)
	resp, _ = h.Handle(context.Background(), makeRequest(t, hctx, "find-ancestor", types.RevisionAncestorParamsData{Prefix: "data/", VersionA: mine.Version, VersionB: newest}))
	want("find-ancestor", resp)
	resp, _ = h.Handle(context.Background(), makeRequest(t, hctx, "status", types.RevisionStatusParamsData{Prefix: "data/"}))
	if st, _ := types.RevisionStatusDataFromEntity(resp.Result); resp.Status != 200 || st.Head != mine.Version {
		t.Fatalf("status at a cut remote history: %d head %s; want 200 head %s: status walks nothing (§16.1)", resp.Status, st.Head, mine.Version)
	}

	// Control: the hidden version held → merge proceeds, status answers.
	hctx.Store.Put(hiddenEnt)
	resp, _ = h.Handle(context.Background(), makeRequest(t, hctx, "status", types.RevisionStatusParamsData{Prefix: "data/"}))
	if resp.Status != 200 {
		t.Fatalf("control status: %d; want 200", resp.Status)
	}
	resp, _ = h.Handle(context.Background(), makeRequest(t, hctx, "find-ancestor", types.RevisionAncestorParamsData{Prefix: "data/", VersionA: mine.Version, VersionB: newest}))
	if res, _ := types.RevisionAncestorResultDataFromEntity(resp.Result); resp.Status != 200 || res.Ancestor != base.Version {
		t.Fatalf("control find-ancestor: %d %s; want 200 base", resp.Status, res.Ancestor)
	}
	resp, _ = h.Handle(context.Background(), makeRequest(t, hctx, "merge", types.RevisionMergeParamsData{Prefix: "data/", RemoteVersion: newest}))
	if resp.Status != 200 {
		ed, _ := types.ErrorDataFromEntity(resp.Result)
		t.Fatalf("control merge: %d %+v; want 200", resp.Status, ed)
	}
}
