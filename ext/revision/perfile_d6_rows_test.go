package revision

// The per-file DRAFT 6 rows (§13.5). Each names the mutation it is red under
// (mutations.go).

import (
	"fmt"
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// REV-MISSING-READ-IS-NO-ANSWER (§13.1): a computation reaches a record, and
// a rule record, that the receiver does not hold. It answers 502
// incomplete_walk naming the entity, declared_by the trie node that names it
// (§14.2: EXTENSION-TREE §3.8 R3's one meaning, never the tree's root above
// it), and nothing is kept. Red under mut_pfmissabsent (the miss read as no
// record; as the default rule).
func TestPerFile_RevMissingReadIsNoAnswer(t *testing.T) {
	r := newPfRig(t)
	d, _, _, rec := openRecordDeep(r)
	W := r.commit(d, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 9})})
	cache := &pfCache{base: map[hash.Hash]hash.Hash{}, checked: map[hash.Hash]bool{}}
	w := newPfWalk(hidingStore{ContentStore: r.cs, hide: map[hash.Hash]bool{rec: true}}, cache)
	w.writeSet(W)
	iw, ok := w.err.(*tree.IncompleteWalkError)
	if !ok {
		t.Fatalf("a write set read over a record not held: err %v, want incomplete_walk naming it", w.err)
	}
	recNode := namingNode(t, r, d, conflictsDir+"p", rec)
	if iw.Missing != rec || iw.DeclaredBy != recNode {
		t.Errorf("incomplete_walk names missing %s declared by %s; want the record %s, declared by the trie node that names it %s (§14.2)", iw.Missing, iw.DeclaredBy, rec, recNode)
	}
	resp := walkFailure("fetch", w.err)
	ed, err := types.ErrorDataFromEntity(resp.Result)
	if resp.Status != 502 || err != nil || ed.Code != "incomplete_walk" || ed.MissingHash != rec || ed.DeclaredBy != recNode {
		t.Errorf("the answer is %d %q missing_hash %s declared_by %s; want 502 incomplete_walk, the record, declared by %s", resp.Status, ed.Code, ed.MissingHash, ed.DeclaredBy, recNode)
	}
	if _, kept := cache.writes[W]; kept {
		t.Error("a write set read short of its record was kept")
	}

	de, _ := loadVersionFromStore(r.cs, d)
	rule := newPfWalk(r.cs, nil).at(de.Root, mergeRulePath)
	other := r.commit(d, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 7})})
	w = newPfWalk(newScratchContent(hidingStore{ContentStore: r.cs, hide: map[hash.Hash]bool{rule: true}}), nil)
	w.syncMerge([]hash.Hash{W, other})
	if iw, ok := w.err.(*tree.IncompleteWalkError); !ok || iw.Missing != rule {
		t.Fatalf("a sync merge over a rule record not held: err %v, want incomplete_walk naming the rule (never the default rule)", w.err)
	} else if ruleNode := namingNode(t, r, W, mergeRulePath, rule); iw.DeclaredBy != ruleNode {
		t.Errorf("the rule's incomplete_walk is declared by %s; want the trie node that names it %s (§14.2)", iw.DeclaredBy, ruleNode)
	}
}

// namingNode is the trie node in v's tree whose bucket binds path to want.
func namingNode(t *testing.T, r *pfRig, v hash.Hash, path string, want hash.Hash) hash.Hash {
	t.Helper()
	e, _ := loadVersionFromStore(r.cs, v)
	got, holder, found, err := tree.TrieLookup(r.cs, e.Root, path)
	if err != nil || !found || got != want {
		t.Fatalf("rig: %s does not bind %s at %s (%s, %v)", v, want, path, got, err)
	}
	return holder
}

// REV-DERIVED-IN-ORDER (§13.1): one transfer carries a writing version W
// above an older derived version D1 that holds an open record, and a newer
// derived version D2 over W and C; W writes the conflicted path p, so its
// write set reads D1's record through the unit. The receiver admits all of them and both
// derived versions recompute. Red under mut_pfheadfirst: D2 first reads W's
// base state D1 before D1's record is computed, and the pull answers 502
// incomplete_walk (with mut_pfmissabsent too, the miss is read as no record
// and D2 is refused 409 derived_mismatch: go's S5/5 3/10 on DRAFT 5 as first
// built).
func TestPerFile_RevDerivedInOrder(t *testing.T) {
	needSpike(t)
	p := newRevPair(t)
	r, setHead := remoteRig(t, p)
	d1, w1, _, _ := openRecord(r)
	W := r.commit(d1, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 3})})
	C := r.commit(w1, map[string]hash.Hash{"c": r.ent(map[string]any{"c": 1})})
	d2 := r.goIn(W, C)
	if e, _ := loadVersionFromStore(r.cs, d2); !e.Derived {
		t.Fatal("rig: D2 is not derived")
	}
	setHead(d2)
	resp := p.pull(t, nil)
	if resp.Status != 200 {
		t.Fatalf("a pull carrying W above D1, under D2, answered %d %s; want 200, each derived version computed in order", resp.Status, errCode(t, resp))
	}
	if ptr, _ := p.remoteRef(t); ptr != d2 {
		t.Fatalf("the remote pointer is %s, want D2 %s", ptr, d2)
	}
	cs := p.local.Store
	for _, v := range []hash.Hash{d1, d2} {
		e, ok := loadVersionFromStore(cs, v)
		if !ok {
			t.Fatalf("derived version %s not admitted", v)
		}
		w := newPfWalk(cs, nil)
		if bad := w.checkOne(v, e); bad != nil || w.err != nil {
			t.Fatalf("derived version %s does not recompute at the receiver: %+v %v", v, bad, w.err)
		}
	}
}

// openRecordDeep is openRecord in a tree deep enough that the record and the
// rule are named by trie nodes below the root, so declared_by can tell the
// naming node (§14.2) from the root of the tree read (go's reading before it).
func openRecordDeep(r *pfRig) (d, w1, w2 hash.Hash, rec hash.Hash) {
	r.t.Helper()
	set := map[string]hash.Hash{"p": r.ent(map[string]any{"x": 0}), mergeRulePath: r.rule("manual", "")}
	for i := 0; i < 256; i++ {
		set[fmt.Sprintf("fill/%03d", i)] = r.ent(map[string]any{"f": i})
	}
	base := r.commit(hash.Hash{}, set)
	w1 = r.commit(base, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 1})})
	w2 = r.commit(base, map[string]hash.Hash{"p": r.ent(map[string]any{"x": 2})})
	d = r.goIn(w1, w2)
	rec = r.at(d, conflictsDir+"p")
	if rec.IsZero() {
		r.t.Fatal("rig: no record")
	}
	de, _ := loadVersionFromStore(r.cs, d)
	for _, path := range []string{conflictsDir + "p", mergeRulePath} {
		if _, holder, _, _ := tree.TrieLookup(r.cs, de.Root, path); holder == de.Root {
			r.t.Fatalf("rig: %s is named by the root; the row cannot tell the naming node from the root", path)
		}
	}
	return d, w1, w2, rec
}
