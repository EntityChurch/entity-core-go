package tree

import (
	"fmt"
	"math/rand"
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestBuildTrie_WritesOnlyTheNodesItsRootReaches: a build authors a path of
// nodes per binding that the next put replaces, and the intermediates depend
// on the order of bindings. BuildTrie writes only the final trie, so the
// store holds exactly the nodes the root reaches, the root is the one the
// incremental puts give, and a rebuild of the same set in another order
// writes nothing. Measured before (go -13-n §3a): ~3000 unreachable nodes per
// rebuild of a 1554-entry trie, held forever. Mutation: BuildTrieFormat puts
// straight into cs → the store holds more than the root reaches, red.
func TestBuildTrie_WritesOnlyTheNodesItsRootReaches(t *testing.T) {
	var bs []Binding
	for i := 0; i < 2000; i++ {
		var h hash.Hash
		h.Digest[0], h.Digest[1], h.Digest[2] = byte(i), byte(i>>8), 9
		bs = append(bs, Binding{Path: fmt.Sprintf("src/d%02d/f%04d.txt", i/100, i), Hash: h})
	}
	cs := store.NewMemoryContentStore()
	root, err := BuildTrie(cs, bs)
	if err != nil {
		t.Fatal(err)
	}
	reach := map[hash.Hash]bool{}
	var walk func(h hash.Hash)
	walk = func(h hash.Hash) {
		if reach[h] {
			return
		}
		reach[h] = true
		node, ok := LoadTrieNode(cs, h)
		if !ok {
			t.Fatalf("node %s the root reaches is not in the store", h)
		}
		for _, e := range node.Data {
			if e.Link != nil {
				walk(*e.Link)
			}
		}
	}
	walk(root)
	if cs.Len() != len(reach) {
		t.Errorf("the store holds %d entities, the root reaches %d nodes: a build wrote nodes nothing references", cs.Len(), len(reach))
	}
	inc := hash.Hash{}
	other := store.NewMemoryContentStore()
	for _, b := range bs {
		if inc, err = TriePut(other, inc, b.Path, b.Hash); err != nil {
			t.Fatal(err)
		}
	}
	if inc != root {
		t.Errorf("BuildTrie's root %s is not the incremental root %s", root, inc)
	}
	shuffled := append([]Binding(nil), bs...)
	rand.New(rand.NewSource(7)).Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
	n := cs.Len()
	again, err := BuildTrie(cs, shuffled)
	if err != nil || again != root || cs.Len() != n {
		t.Errorf("a rebuild in another order: root %s (want %s), %d new entities (want 0), err %v", again, root, cs.Len()-n, err)
	}
	empty, err := BuildTrie(store.NewMemoryContentStore(), nil)
	if err != nil || empty.IsZero() {
		t.Errorf("an empty build: %s, %v", empty, err)
	}
	_ = types.TypeTreeSnapshotNode
}

// TestTriePutAll_IsTriePutInSequenceWithoutItsIntermediates: the root is the
// one TriePut once per binding gives, and the store gains only the nodes the
// new root reaches that it did not hold. Mutation: putAll puts straight into
// the base store → the intermediates of 200 puts stay, red.
func TestTriePutAll_IsTriePutInSequenceWithoutItsIntermediates(t *testing.T) {
	var base []Binding
	for i := 0; i < 2000; i++ {
		var h hash.Hash
		h.Digest[0], h.Digest[1], h.Digest[2] = byte(i), byte(i>>8), 5
		base = append(base, Binding{Path: fmt.Sprintf("a/f%04d", i), Hash: h})
	}
	var more []Binding
	for i := 0; i < 200; i++ {
		var h hash.Hash
		h.Digest[0], h.Digest[1], h.Digest[2] = byte(i), 0xFF, 5
		more = append(more, Binding{Path: fmt.Sprintf("m/g%03d", i), Hash: h})
	}
	cs := store.NewMemoryContentStore()
	root, err := BuildTrie(cs, base)
	if err != nil {
		t.Fatal(err)
	}
	seq := root
	other := store.NewMemoryContentStore()
	if _, err := BuildTrie(other, base); err != nil {
		t.Fatal(err)
	}
	for _, b := range more {
		if seq, err = TriePut(other, seq, b.Path, b.Hash); err != nil {
			t.Fatal(err)
		}
	}
	n := cs.Len()
	got, err := TriePutAll(cs, root, more)
	if err != nil || got != seq {
		t.Fatalf("TriePutAll root %s, TriePut in sequence %s, err %v", got, seq, err)
	}
	reach := map[hash.Hash]bool{}
	var walk func(h hash.Hash)
	walk = func(h hash.Hash) {
		if reach[h] {
			return
		}
		reach[h] = true
		node, ok := LoadTrieNode(cs, h)
		if !ok {
			t.Fatalf("node %s the new root reaches is not in the store", h)
		}
		for _, e := range node.Data {
			if e.Link != nil {
				walk(*e.Link)
			}
		}
	}
	walk(got)
	if added := cs.Len() - n; added > len(reach) {
		t.Errorf("TriePutAll wrote %d entities; the new root reaches %d nodes in all", added, len(reach))
	}
	if got, err := TriePutAll(cs, root, nil); err != nil || got != root {
		t.Errorf("no bindings: %s, %v; want the root unchanged", got, err)
	}
}
