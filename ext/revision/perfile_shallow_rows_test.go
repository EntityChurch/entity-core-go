package revision

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
)

// REV-SHALLOW-RELATION-3 (EXTENSION-REVISION 4.0 §11.2a, restated: §3.5's
// deciding members are found by reachability, reading nothing below the
// frontier). Two diverged heads a, b over a common X whose parent w is not
// held: the sync merge completes, and its root is the one a peer holding w
// computes, both where the field merge resolves (it reads the per-path
// base's entity, X's) and where the path stays open. Control: b2 over X2
// and Y, Y's parent not held, a boundary only b2's walk reaches: 409
// shallow_history naming Y. And a boundary whose own state at the path is an
// open conflict cannot be stood on: 409 naming it.
//
// go answered 409 naming w at every arm until 2026-12-19: a generation, the
// descent walk's bound, recursed to the start of history, and the per-path
// base asked whether X wrote the path, which only w answers.
func TestPerFile_RevShallowRelation3(t *testing.T) {
	r := newPfRig(t)
	doc := func(x, y string) hash.Hash { return r.ent(map[string]any{"x": x, "y": y}) }
	w := r.commit(hash.Hash{}, map[string]hash.Hash{"f": doc("w", "w"), "g": doc("w", "w")})
	x := r.commit(w, map[string]hash.Hash{"f": doc("0", "0"), "g": doc("0", "0")})
	a := r.commit(x, map[string]hash.Hash{"f": doc("a", "0"), "g": doc("a", "0")})
	b := r.commit(x, map[string]hash.Hash{"f": doc("0", "b"), "g": doc("b", "0")})

	deep := newPfWalk(r.cs, nil).syncMerge([]hash.Hash{a, b})
	shallowW := newPfWalk(hidingStore{ContentStore: r.cs, hide: map[hash.Hash]bool{w: true}}, nil)
	shallow := shallowW.syncMerge([]hash.Hash{a, b})
	if shallowW.err != nil {
		t.Fatalf("a sync merge over X, whose parent is not held: %v; want it to complete (reachability reads nothing below the frontier)", shallowW.err)
	}
	if shallow.root != deep.root {
		t.Fatalf("shallow root %s, deep root %s: a peer short of w computes another state", shallow.root, deep.root)
	}
	if got := rootAt(t, r, shallow.root, "f"); got != doc("a", "b") {
		t.Errorf("f = %s; want the field merge over X's entity, %s", got, doc("a", "b"))
	}
	if len(shallow.open) != 1 || shallow.open[0] != "g" {
		t.Errorf("open %v; want g alone (one field changed two ways)", shallow.open)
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
		cw := newPfWalk(hidingStore{ContentStore: c.cs, hide: map[hash.Hash]bool{w2: true, v: true}}, nil)
		cw.syncMerge([]hash.Hash{a2, b2})
		if se, ok := cw.err.(*shallowHistoryError); !ok || se.version != y {
			t.Fatalf("control: err %v; want 409 shallow_history naming Y %s, the boundary a2's walk never reaches (X2 %s sorts first)", cw.err, y, x2)
		}
		break
	}

	// A boundary whose state at f is an open conflict: its frontier there is
	// below the boundary.
	o := newPfRig(t)
	ob := o.commit(hash.Hash{}, map[string]hash.Hash{"f": o.ent(map[string]any{"v": "0"})})
	o1 := o.commit(ob, map[string]hash.Hash{"f": o.ent(map[string]any{"v": "1"})})
	o2 := o.commit(ob, map[string]hash.Hash{"f": o.ent(map[string]any{"v": "2"})})
	d := o.goIn(o1, o2) // f open, its record in d
	oX := o.commit(d, map[string]hash.Hash{"h": o.ent(map[string]any{"v": "h"})})
	oa := o.commit(oX, map[string]hash.Hash{"k": o.ent(map[string]any{"v": "a"})})
	obb := o.commit(oX, map[string]hash.Hash{"f": o.ent(map[string]any{"v": "b"})})
	ow := newPfWalk(hidingStore{ContentStore: o.cs, hide: map[hash.Hash]bool{d: true}}, nil)
	ow.syncMerge([]hash.Hash{oa, obb})
	if se, ok := ow.err.(*shallowHistoryError); !ok || se.version != oX {
		t.Fatalf("a boundary holding f open: err %v; want 409 shallow_history naming it %s", ow.err, oX)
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

// A descent through a version not held is unknown, never "no": b → u → a with
// u not held. A cut generation (genOf) puts b no higher than a, and pruning on
// it answered false with no error at cfa1daf7; the walk fails at the
// boundary b instead, as it did before generations tolerated a boundary.
func TestPerFile_ADescentThroughAVersionNotHeldIsUnknown(t *testing.T) {
	r := newPfRig(t)
	a := r.commit(hash.Hash{}, map[string]hash.Hash{"f": r.ent(map[string]any{"v": "a"})})
	u := r.commit(a, map[string]hash.Hash{"f": r.ent(map[string]any{"v": "u"})})
	b := r.commit(u, map[string]hash.Hash{"f": r.ent(map[string]any{"v": "b"})})
	w := newPfWalk(hidingStore{ContentStore: r.cs, hide: map[hash.Hash]bool{u: true}}, nil)
	if w.descends(b, a) {
		t.Fatal("b descends from a through u, which is not held: the walk cannot know it")
	}
	if se, ok := w.err.(*shallowHistoryError); !ok || se.version != b {
		t.Fatalf("err %v; want shallow_history naming the boundary b %s", w.err, b)
	}
}
