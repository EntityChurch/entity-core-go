package tree

// EXTENSION-TREE §3.8, the walk contract, and its §12.1 vectors
// TREE-WALK-WITHHELD-1 / CONTROL-1 / PARENT-1. The assertion is the error,
// never the count: a count also passes on a walk that returns N by luck of
// which branch was cut.

import (
	"errors"
	"fmt"
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// withheldTrie builds n bindings into a fresh store and returns it, the root,
// and one interior node the root links to (not yet removed).
func withheldTrie(t *testing.T, n int, tag string) (*store.MemoryContentStore, hash.Hash, hash.Hash) {
	t.Helper()
	cs := store.NewMemoryContentStore()
	var bs []Binding
	for i := 0; i < n; i++ {
		e := makeEntity(t, "test/doc", fmt.Sprintf("%s %d", tag, i))
		bs = append(bs, Binding{Path: fmt.Sprintf("k%03d", i), Hash: e.ContentHash})
	}
	root, err := BuildTrie(cs, bs)
	if err != nil {
		t.Fatal(err)
	}
	node, ok := LoadTrieNode(cs, root)
	if !ok {
		t.Fatal("rig: root not built")
	}
	for _, e := range node.Data {
		if e.IsLink() {
			return cs, root, *e.Link
		}
	}
	t.Fatal("rig: the root must link to an interior node")
	return nil, hash.Hash{}, hash.Hash{}
}

func wantIncomplete(t *testing.T, what string, err error, missing, declaredBy hash.Hash) {
	t.Helper()
	iw, ok := AsIncompleteWalk(err)
	if !ok || !errors.Is(err, ErrIncompleteWalk) {
		t.Fatalf("%s: err %v, want incomplete_walk", what, err)
	}
	if iw.Missing != missing || iw.DeclaredBy != declaredBy {
		t.Errorf("%s: missing %s declared_by %s; want %s declared by %s (R3)", what, iw.Missing, iw.DeclaredBy, missing, declaredBy)
	}
}

func TestWalkContract_CollectAllBindings(t *testing.T) {
	cs, root, interior := withheldTrie(t, 120, "walk")
	// CONTROL-1: fully served → exactly N, no error.
	got, err := CollectAllBindings(cs, root, "")
	if err != nil || len(got) != 120 {
		t.Fatalf("control: %d bindings, err %v; want 120, nil", len(got), err)
	}
	// WITHHELD-1 + PARENT-1.
	cs.Remove(interior)
	got, err = CollectAllBindings(cs, root, "")
	wantIncomplete(t, "withheld interior", err, interior, root)
	if got != nil {
		t.Errorf("withheld interior: returned %d bindings alongside the error; want none", len(got))
	}
	// A non-zero root that does not resolve; declared_by is the caller's.
	cs2 := store.NewMemoryContentStore()
	_, err = CollectAllBindings(cs2, root, "")
	wantIncomplete(t, "unresolvable root", err, root, hash.Hash{})
	// Zero is the empty trie, not a miss.
	if b, err := CollectAllBindings(cs2, hash.Hash{}, ""); err != nil || len(b) != 0 {
		t.Errorf("zero root: %d, %v; want empty, nil", len(b), err)
	}
}

func TestWalkContract_TrieDiff(t *testing.T) {
	cs, root, interior := withheldTrie(t, 120, "diff")
	empty, _ := BuildTrie(cs, nil)
	added, _, _, _, err := TrieDiff(cs, empty, root)
	if err != nil || len(added) != 120 {
		t.Fatalf("control: added %d, err %v", len(added), err)
	}
	cs.Remove(interior)
	for name, pair := range map[string][2]hash.Hash{
		"added side":   {empty, root},
		"removed side": {root, empty},
		"identical":    {root, root},
	} {
		_, _, _, _, err := TrieDiff(cs, pair[0], pair[1])
		wantIncomplete(t, name, err, interior, root)
	}
}

// The diff OPERATION answers 502 incomplete_walk, carrying the cut point; a
// root that does not resolve is declared by the snapshot that named it.
func TestWalkContract_DiffOperation(t *testing.T) {
	h, cs, li, pid, _ := filterHarness(t)
	var bs []Binding
	for i := 0; i < 120; i++ {
		e := makeEntity(t, "test/doc", fmt.Sprintf("op %d", i))
		bs = append(bs, Binding{Path: fmt.Sprintf("k%03d", i), Hash: e.ContentHash})
	}
	root, err := BuildTrie(cs, bs)
	if err != nil {
		t.Fatal(err)
	}
	empty, _ := BuildTrie(cs, nil)
	put := func(r hash.Hash) hash.Hash {
		e, _ := types.SnapshotData{Root: r}.ToEntity()
		if _, err := cs.Put(e); err != nil {
			t.Fatal(err)
		}
		return e.ContentHash
	}
	base, target := put(empty), put(root)
	r := &a67Rig{h: h, cs: cs, li: li, pid: pid}
	diff := func() (uint, types.ErrorData) {
		p, _ := types.DiffRequestData{Base: base, Target: target}.ToEntity()
		resp := r.do(t, "diff", p, entity.Entity{}, nil, nil)
		ed, _ := types.ErrorDataFromEntity(resp.Result)
		return resp.Status, ed
	}
	if st, _ := diff(); st != 200 {
		t.Fatalf("control diff: %d", st)
	}
	node, _ := LoadTrieNode(cs, root)
	var interior hash.Hash
	for _, e := range node.Data {
		if e.IsLink() {
			interior = *e.Link
			break
		}
	}
	rootEnt, _ := cs.Get(root)
	interiorEnt, _ := cs.Get(interior)
	cs.Remove(interior)
	st, ed := diff()
	if st != 502 || ed.Code != "incomplete_walk" || ed.MissingHash != interior || ed.DeclaredBy != root {
		t.Errorf("withheld interior: %d %+v; want 502 incomplete_walk missing %s declared_by %s", st, ed, interior, root)
	}
	cs.Put(interiorEnt)
	cs.Remove(root)
	st, ed = diff()
	if st != 502 || ed.Code != "incomplete_walk" || ed.MissingHash != root || ed.DeclaredBy != target {
		t.Errorf("unresolvable root: %d %+v; want 502 incomplete_walk missing the root declared_by the target snapshot", st, ed)
	}
	cs.Put(rootEnt)
}

// A remove whose CHAMP collapse must count a sub-node it cannot load fails.
// It used to count the sub-node as zero, so removing keys BESIDE a missing
// node (never through it) collapsed the parent into a short bucket and
// silently dropped every binding under the missing node.
func TestWalkContract_TrieRemoveCollapse(t *testing.T) {
	cs, root, _ := withheldTrie(t, 3000, "rm")
	rootNode, _ := LoadTrieNode(cs, root)
	var parent, grandchild hash.Hash
	for _, e := range rootNode.Data {
		if !e.IsLink() {
			continue
		}
		n, _ := LoadTrieNode(cs, *e.Link)
		for _, ce := range n.Data {
			if ce.IsLink() {
				parent, grandchild = *e.Link, *ce.Link
				break
			}
		}
		if !grandchild.IsZero() {
			break
		}
	}
	if grandchild.IsZero() {
		t.Fatal("rig: no depth-2 node at 3000 keys")
	}
	pNode, _ := LoadTrieNode(cs, parent)
	under, err := CollectSubtreeTuples(cs, pNode, parent)
	if err != nil {
		t.Fatal(err)
	}
	gNode, _ := LoadTrieNode(cs, grandchild)
	inG, err := CollectSubtreeTuples(cs, gNode, grandchild)
	if err != nil {
		t.Fatal(err)
	}
	skip := map[string]bool{}
	for _, tu := range inG {
		skip[tu.Key] = true
	}
	cs.Remove(grandchild)
	for _, tu := range under {
		if skip[tu.Key] {
			continue
		}
		_, err := TrieRemove(cs, root, tu.Key)
		wantIncomplete(t, "remove beside a missing node", err, grandchild, parent)
		return
	}
	t.Fatal("rig: every key under the parent routes through the grandchild")
}
