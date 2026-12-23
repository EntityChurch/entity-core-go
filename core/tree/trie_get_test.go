package tree

import (
	"fmt"
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
)

// TrieGet agrees with the full walk at every key of a trie deep enough to
// have links, answers not-found for an unbound key, and refuses a missing
// node as an incomplete walk.
func TestTrieGet_AgreesWithTheFullWalk(t *testing.T) {
	cs := store.NewMemoryContentStore()
	var bindings []Binding
	for i := 0; i < 200; i++ {
		e, _ := entity.NewEntity("test/v", []byte(fmt.Sprintf("\x63%03d", i)))
		cs.Put(e)
		bindings = append(bindings, Binding{Path: fmt.Sprintf("k/%d", i), Hash: e.ContentHash})
	}
	root, err := BuildTrie(cs, bindings)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range bindings {
		v, ok, err := TrieGet(cs, root, b.Path)
		if err != nil || !ok || v != b.Hash {
			t.Fatalf("TrieGet(%s) = %s %v %v; want %s", b.Path, v, ok, err, b.Hash)
		}
	}
	if _, ok, err := TrieGet(cs, root, "k/none"); ok || err != nil {
		t.Fatalf("unbound key: found=%v err=%v", ok, err)
	}
	if _, ok, err := TrieGet(cs, hash.Hash{}, "k/1"); ok || err != nil {
		t.Fatalf("zero root: found=%v err=%v", ok, err)
	}
	// A trie whose root is not held is an incomplete walk, never not-found.
	missing := store.NewMemoryContentStore()
	if _, _, err := TrieGet(missing, root, "k/1"); err == nil {
		t.Fatal("a root not held answered without error")
	} else if iw, ok := AsIncompleteWalk(err); !ok || iw.Missing != root {
		t.Fatalf("err = %v; want an incomplete walk naming the root", err)
	}
}
