package revision

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
)

// The rows of per-file Am. 14 (§23.5; arch -20-a A-20a-2): what a walk knows
// at a shallow boundary (§23.2), and the boundary a 409 names (§23.3). Each
// shallow peer here is the deep one's store with versions hidden, so the
// deep peer's answer is computed beside it.

func hiding(r *pfRig, vs ...hash.Hash) *pfWalk {
	hide := map[hash.Hash]bool{}
	for _, v := range vs {
		hide[v] = true
	}
	return newPfWalk(hidingStore{ContentStore: r.cs, hide: hide}, nil)
}

func wantShallow(t *testing.T, w *pfWalk, at hash.Hash, what string) {
	t.Helper()
	if se, ok := w.err.(*shallowHistoryError); !ok || se.version != at {
		t.Fatalf("%s: err %v; want 409 shallow_history naming %s", what, w.err, at)
	}
}

// REV-SHALLOW-RELATION-3 (restated, §23.5): two diverged heads a, b over a
// common X whose parent w is not held. g both wrote, one field changed two
// ways: the merge completes with g open, its record naming the two writes,
// over the third case (a base at one writing boundary that leaves g open,
// as a base of several would). h one head wrote: that write (every
// boundary superseded). k neither wrote: the members' binding. The root is
// the one a peer holding w computes. Control: a boundary only one walk
// reaches → 409 naming it. And a boundary that holds a path open is
// superseded by a write to it above (fact 1): that write.
//
// Red under mut_shallownothird (the third case refused). go answered 409
// naming w at every arm until 2026-12-19.
func TestPerFile_RevShallowRelation3(t *testing.T) {
	r := newPfRig(t)
	doc := func(x, y string) hash.Hash { return r.ent(map[string]any{"x": x, "y": y}) }
	w := r.commit(hash.Hash{}, map[string]hash.Hash{"g": doc("w", "w"), "h": doc("w", "w"), "k": doc("w", "w")})
	x := r.commit(w, map[string]hash.Hash{"g": doc("0", "0"), "h": doc("0", "0"), "k": doc("0", "0")})
	a := r.commit(x, map[string]hash.Hash{"g": doc("a", "0"), "h": doc("a", "0")})
	b := r.commit(x, map[string]hash.Hash{"g": doc("b", "0")})

	deep := newPfWalk(r.cs, nil).syncMerge([]hash.Hash{a, b})
	sw := hiding(r, w)
	shallow := sw.syncMerge([]hash.Hash{a, b})
	if sw.err != nil {
		t.Fatalf("a sync merge over X, whose parent is not held: %v; want it to complete (§23.2's three cases)", sw.err)
	}
	if shallow.root != deep.root {
		t.Fatalf("shallow root %s, deep root %s: a peer short of w computes another state", shallow.root, deep.root)
	}
	if len(shallow.open) != 1 || shallow.open[0] != "g" {
		t.Errorf("open %v; want g alone (one field changed two ways)", shallow.open)
	}
	rec := newPfWalk(r.cs, nil).record(shallow.root, "g")
	if rec == nil || len(rec.Frontier) != 2 || !rec.Names(doc("a", "0")) || !rec.Names(doc("b", "0")) {
		t.Errorf("g's record %+v; want it naming a's and b's writes", rec)
	}
	if got := rootAt(t, r, shallow.root, "h"); got != doc("a", "0") {
		t.Errorf("h = %s; want a's write %s", got, doc("a", "0"))
	}
	if got := rootAt(t, r, shallow.root, "k"); got != doc("0", "0") {
		t.Errorf("k = %s; want the members' binding %s", got, doc("0", "0"))
	}

	// Control: a boundary only one walk reaches. Drawn so X2, the boundary
	// both walks reach, sorts before Y: a name taken by hash order alone is
	// X2.
	for i := 0; ; i++ {
		if i == 64 {
			t.Fatal("rig: no draw in 64 put X2 before Y by hash")
		}
		c := newPfRig(t)
		ent := func(v string) hash.Hash { return c.ent(map[string]any{"v": v, "n": i}) }
		w2 := c.commit(hash.Hash{}, map[string]hash.Hash{"f": ent("w2")})
		x2 := c.commit(w2, map[string]hash.Hash{"f": ent("X2")})
		v := c.commit(hash.Hash{}, map[string]hash.Hash{"f": ent("v")})
		y := c.commit(v, map[string]hash.Hash{"f": ent("Y")})
		if !hashLess(x2, y) {
			continue
		}
		a2 := c.commit(x2, map[string]hash.Hash{"f": ent("a2")})
		b2 := c.commit(c.goIn(x2, y), map[string]hash.Hash{"f": ent("b2")})
		cw := hiding(c, w2, v)
		cw.syncMerge([]hash.Hash{a2, b2})
		wantShallow(t, cw, y, "control: the boundary a2's walk never reaches")
		break
	}

	// A boundary whose state at f is an open conflict, and a write to f
	// above it: the write supersedes everything below the boundary.
	o := newPfRig(t)
	ob := o.commit(hash.Hash{}, map[string]hash.Hash{"f": o.ent(map[string]any{"v": "0"})})
	o1 := o.commit(ob, map[string]hash.Hash{"f": o.ent(map[string]any{"v": "1"})})
	o2 := o.commit(ob, map[string]hash.Hash{"f": o.ent(map[string]any{"v": "2"})})
	d := o.goIn(o1, o2) // f open, its record in d
	oX := o.commit(d, map[string]hash.Hash{"h": o.ent(map[string]any{"v": "h"})})
	oa := o.commit(oX, map[string]hash.Hash{"k": o.ent(map[string]any{"v": "a"})})
	obb := o.commit(oX, map[string]hash.Hash{"f": o.ent(map[string]any{"v": "b"})})
	odeep := newPfWalk(o.cs, nil).syncMerge([]hash.Hash{oa, obb})
	ow := hiding(o, d)
	om := ow.syncMerge([]hash.Hash{oa, obb})
	if ow.err != nil || om.root != odeep.root {
		t.Fatalf("a boundary holding f open, f written above it: err %v, root %s; want the deep root %s (fact 1)", ow.err, om.root, odeep.root)
	}
}

func rootAt(t *testing.T, r *pfRig, root hash.Hash, path string) hash.Hash {
	t.Helper()
	h, _, found, err := tree.TrieLookup(r.cs, root, path)
	if err != nil || !found {
		t.Fatalf("rig: %s binds nothing at %s (%v)", root, path, err)
	}
	return h
}

// REV-SHALLOW-BASE-AT-A-BOUNDARY (§23.5), in three DAGs a deep peer tells
// apart, under three-way and keep-both: heads a, b over X, X's parent not
// held, each changing a different field of p. (1) X wrote p: deep resolves.
// (2) X binds what a sync merge below it field-merged from two writes, with
// no record (arch's counterexample): deep leaves p open, a base of two. (3)
// X binds what two identical saves below it bind: deep open too. A shallow
// peer cannot tell them apart, so all six answer 409 naming X; with the
// history held each gives the deep answer.
//
// Red under mut_shallowboundarybase (go cfa1daf7: the boundary's binding
// read as the base, and the resolved plan kept): DAGs 2 and 3 resolve.
func TestPerFile_RevShallowBaseAtABoundary(t *testing.T) {
	for _, strategy := range []string{"three-way", "keep-both"} {
		for _, dag := range []string{"X wrote p", "a sync merge field-merged two writes", "two identical saves"} {
			r := newPfRig(t)
			doc := func(x, y, z int) hash.Hash { return r.ent(map[string]any{"x": x, "y": y, "z": z}) }
			root := r.commit(hash.Hash{}, map[string]hash.Hash{"p": doc(0, 0, 0), mergeRulePath: r.rule(strategy, "")})
			var below, x hash.Hash
			deepOpen := true
			switch dag {
			case "X wrote p":
				below = r.commit(root, map[string]hash.Hash{"q": r.ent(map[string]any{"v": "below"})})
				x = r.commit(below, map[string]hash.Hash{"p": doc(1, 1, 0)})
				deepOpen = false
			case "a sync merge field-merged two writes":
				w1 := r.commit(root, map[string]hash.Hash{"p": doc(1, 0, 0)})
				w2 := r.commit(root, map[string]hash.Hash{"p": doc(0, 1, 0)})
				below = r.goIn(w1, w2)
				if r.record(below, "p") != nil || r.at(below, "p") != doc(1, 1, 0) {
					t.Fatalf("rig: the sync merge below X did not field-merge p")
				}
				x = r.commit(below, map[string]hash.Hash{"q": r.ent(map[string]any{"v": "X"})})
			default:
				s1 := r.commit(root, map[string]hash.Hash{"p": doc(1, 1, 0), "s1": r.ent(map[string]any{"v": 1})})
				s2 := r.commit(root, map[string]hash.Hash{"p": doc(1, 1, 0), "s2": r.ent(map[string]any{"v": 2})})
				below = r.goIn(s1, s2)
				x = r.commit(below, map[string]hash.Hash{"q": r.ent(map[string]any{"v": "X"})})
			}
			a := r.commit(x, map[string]hash.Hash{"p": doc(1, 1, 7)})
			b := r.commit(x, map[string]hash.Hash{"p": doc(9, 1, 0)})

			name := strategy + ", " + dag
			deep := newPfWalk(r.cs, nil).syncMerge([]hash.Hash{a, b})
			if open := len(deep.open) == 1 && deep.open[0] == "p"; open != deepOpen {
				t.Fatalf("%s: the deep merge leaves %v open; want p open %v", name, deep.open, deepOpen)
			}
			sw := hiding(r, below)
			sw.syncMerge([]hash.Hash{a, b})
			wantShallow(t, sw, x, name)
		}
	}
}

// REV-SHALLOW-DESCENT-UNKNOWN (§23.5, in process): b → u → a with u not
// held: descent(b, a) has no answer, never no, its line ending at b; with u
// held, yes. Control: x → u with u not held, t a descendant of x:
// descent(x, t) is no, since the line ends at x and t descends from x.
//
// Red under mut_shallowparentnone (a parent not held read as no parent).
// cfa1daf7 pruned on a cut generation and answered no with no error.
func TestPerFile_ADescentThroughAVersionNotHeldIsUnknown(t *testing.T) {
	r := newPfRig(t)
	a := r.commit(hash.Hash{}, map[string]hash.Hash{"f": r.ent(map[string]any{"v": "a"})})
	u := r.commit(a, map[string]hash.Hash{"f": r.ent(map[string]any{"v": "u"})})
	b := r.commit(u, map[string]hash.Hash{"f": r.ent(map[string]any{"v": "b"})})
	d := hiding(r, u).descent(b, a)
	if d.ans != descUnknown || len(d.ends) != 1 || d.ends[0] != b {
		t.Fatalf("descent(b, a) through u, not held: %+v; want no answer, its line ending at b %s", d, b)
	}
	if d := newPfWalk(r.cs, nil).descent(b, a); d.ans != descYes {
		t.Fatalf("descent(b, a) with u held: %+v; want yes", d)
	}
	sw := hiding(r, u)
	if sw.descends(b, a) {
		t.Fatal("descends(b, a) answered yes across u")
	}
	wantShallow(t, sw, b, "descends with no answer")

	// Control.
	c := newPfRig(t)
	cu := c.commit(hash.Hash{}, map[string]hash.Hash{"f": c.ent(map[string]any{"v": "u"})})
	cx := c.commit(cu, map[string]hash.Hash{"f": c.ent(map[string]any{"v": "x"})})
	ct := c.commit(cx, map[string]hash.Hash{"f": c.ent(map[string]any{"v": "t"})})
	if d := hiding(c, cu).descent(cx, ct); d.ans != descNo {
		t.Fatalf("control: descent(x, t), t a descendant of x and x's parent not held: %+v; want no", d)
	}
}

// A descent ending at a boundary the target descends from is no, and the
// walk goes on past it: b over {u, y}, u not held, y → a. The line through
// u ends at b with no answer, and the line through y finds a: yes.
func TestPerFile_ADescentFoundPastAnUnansweredLineIsYes(t *testing.T) {
	r := newPfRig(t)
	a := r.commit(hash.Hash{}, map[string]hash.Hash{"f": r.ent(map[string]any{"v": "a"})})
	y := r.commit(a, map[string]hash.Hash{"f": r.ent(map[string]any{"v": "y"})})
	u := r.commit(hash.Hash{}, map[string]hash.Hash{"f": r.ent(map[string]any{"v": "u"})})
	b := r.version(r.root(map[string]hash.Hash{"f": r.ent(map[string]any{"v": "b"})}), false, u, y)
	if d := hiding(r, u).descent(b, a); d.ans != descYes {
		t.Fatalf("descent(b, a), a found through y while u is not held: %+v; want yes", d)
	}
}

// REV-SHALLOW-FRONTIER-CUT-AT-A-BOUNDARY (§23.5, from rust R-20b-1 item 1;
// arch -20-b): a frontier whose covered line ends at a boundary. Z ← u ← Y ← W ← a, Y ← Y′, Z ← Z2, b over {Z2, Y′}, u not held,
// W and Z writing q. W supersedes Y; Z, found from b, lies below Y, so a
// deep peer's frontier is {W}. Without a descent test between the found
// writes it is {W, Z}: the test has no answer, so the walk answers 409
// naming Y. Red under mut_shallowmaximalsoft.
func TestPerFile_AFrontierUnderAWriteCutAtABoundaryIsNoAnswer(t *testing.T) {
	r := newPfRig(t)
	e := func(v string) hash.Hash { return r.ent(map[string]any{"v": v}) }
	z := r.commit(hash.Hash{}, map[string]hash.Hash{"q": e("Z")})
	u := r.commit(z, map[string]hash.Hash{"o": e("u")})
	y := r.commit(u, map[string]hash.Hash{"o": e("Y")})
	w := r.commit(y, map[string]hash.Hash{"q": e("W")})
	a := r.commit(w, map[string]hash.Hash{"o": e("a")})
	y1 := r.commit(y, map[string]hash.Hash{"o": e("Y'")})
	z2 := r.commit(z, map[string]hash.Hash{"o": e("Z2")})
	// b is derived, so it has no base state of its own to compute: a
	// writing b's base state refuses at Y first, and the row would not
	// reach the frontier's own test.
	b := r.version(r.root(map[string]hash.Hash{"q": e("Z"), "o": e("Z2")}), true, z2, y1)

	deep := newPfWalk(r.cs, nil)
	if F, open := deep.frontierOf("q", []hash.Hash{a, b}); deep.err != nil || len(open) != 0 || len(F) != 1 || F[0] != w {
		t.Fatalf("rig: the deep frontier at q is %v (open %v, %v); want {W}", F, open, deep.err)
	}
	sw := hiding(r, u)
	sw.frontierOf("q", []hash.Hash{a, b})
	wantShallow(t, sw, y, "a frontier whose covered line ends at Y")
}

// REV-SHALLOW-MAXIMAL-PAST-ITS-LAST-MEMBER (§23.5, from rust R-20b-1 item 2;
// arch -20-b): maximal does not stop at its last member. go's maximal is
// pairwise, so the row's mutation (a generation-ordered walk that stops once
// every member has popped) has no counterpart here; the nearest is an
// unanswered descent read as no.
// {B, z}, z ← … ← X ← Y1 ← B, X not held, z held to its root with the longer
// history, so its generation puts it above B. The deep answer is {B}; the
// descent B over z has no answer, so maximal answers 409 naming Y1. Red
// under mut_shallowmaximalsoft.
func TestPerFile_MaximalDoesNotStopAtItsLastMemberAboveABoundary(t *testing.T) {
	r := newPfRig(t)
	e := func(v string) hash.Hash { return r.ent(map[string]any{"v": v}) }
	zv := r.commit(hash.Hash{}, map[string]hash.Hash{"f": e("z0")})
	for i := 1; i < 6; i++ {
		zv = r.commit(zv, map[string]hash.Hash{"f": r.ent(map[string]any{"v": "z", "i": i})})
	}
	x := r.commit(zv, map[string]hash.Hash{"f": e("X")})
	y1 := r.commit(x, map[string]hash.Hash{"f": e("Y1")})
	bv := r.commit(y1, map[string]hash.Hash{"f": e("B")})
	if got := newPfWalk(r.cs, nil).maximal([]hash.Hash{bv, zv}); len(got) != 1 || got[0] != bv {
		t.Fatalf("rig: deep maximal %v; want {B}", got)
	}
	sw := hiding(r, x)
	if g, b := sw.gen(zv), sw.gen(bv); g <= b {
		t.Fatalf("rig: z's generation %d is not above B's cut one %d", g, b)
	}
	sw.maximal([]hash.Hash{bv, zv})
	wantShallow(t, sw, y1, "maximal over {B, z}")
}

// §23.3: a 409 names the smallest boundary a failing case stood on, as
// unsigned bytes, whichever order the walk met them. Heads a, b over a
// derived M whose parents are two boundaries Z1, Z2, each head changing a
// different field of p: the base walk reaches both and no common write.
// Drawn both ways round. Red under mut_shallowlargest.
func TestPerFile_ARefusalNamesTheSmallestBoundaryWhicheverOrder(t *testing.T) {
	for _, smallFirst := range []bool{true, false} {
		for i := 0; ; i++ {
			if i == 64 {
				t.Fatal("rig: no draw in 64")
			}
			r := newPfRig(t)
			doc := func(x, y int) hash.Hash { return r.ent(map[string]any{"x": x, "y": y, "n": i}) }
			h1 := r.commit(hash.Hash{}, map[string]hash.Hash{"p": doc(0, 0)})
			z1 := r.commit(h1, map[string]hash.Hash{"p": doc(1, 0)})
			h2 := r.commit(hash.Hash{}, map[string]hash.Hash{"p": doc(0, 0), "o": doc(2, 2)})
			z2 := r.commit(h2, map[string]hash.Hash{"p": doc(1, 0), "o": doc(3, 3)})
			if hashLess(z1, z2) != smallFirst {
				continue
			}
			m := r.version(r.root(map[string]hash.Hash{"p": doc(1, 0), "o": doc(3, 3)}), true, z1, z2)
			a := r.commit(m, map[string]hash.Hash{"p": doc(5, 0)})
			b := r.commit(m, map[string]hash.Hash{"p": doc(1, 6)})
			small := z1
			if !smallFirst {
				small = z2
			}
			sw := hiding(r, h1, h2)
			sw.syncMerge([]hash.Hash{a, b})
			wantShallow(t, sw, small, "two boundaries under every write")
			break
		}
	}
}

// §23.2's third case on a handler's base (§5.1): a peer's own resolution
// over a base at a boundary is no answer. Heads over X, X's parent not
// held, one field of p changed two ways: the sync merge leaves p open
// (the third case), and the peer's handler would resolve it over X's
// binding as the base. Red when the own road does not ask where its base
// stood (mut_shallowboundarybase).
func TestPerFile_AHandlersResolutionOverABaseAtABoundaryIsNoAnswer(t *testing.T) {
	r := newPfRig(t)
	doc := func(x int) hash.Hash { return r.ent(map[string]any{"x": x}) }
	w := r.commit(hash.Hash{}, map[string]hash.Hash{"p": doc(0)})
	x := r.commit(w, map[string]hash.Hash{"p": doc(1)})
	a := r.commit(x, map[string]hash.Hash{"p": doc(2)})
	b := r.commit(x, map[string]hash.Hash{"p": doc(3)})
	sw := hiding(r, w)
	m := sw.syncMerge([]hash.Hash{a, b})
	if sw.err != nil || len(m.open) != 1 {
		t.Fatalf("rig: the shallow sync merge: open %v, %v; want p open (the third case)", m.open, sw.err)
	}
	d := r.version(m.root, true, m.cover...)
	resolved := doc(4)
	calls := 0
	own := handlerOwn(func(_ string, _, _, _ hash.Hash) (hash.Hash, bool) { calls++; return resolved, true })
	if _, ok := sw.ownResolutions(d, m.open, own); ok {
		t.Fatal("the peer's own handler resolved p over X's binding as its base")
	}
	wantShallow(t, sw, x, "a handler's base at a boundary")
	if calls != 1 {
		t.Fatalf("handler calls %d; want 1", calls)
	}
}
