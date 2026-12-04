package revision

// EXTENSION-TREE §3.8 R1 on the revision walks: a version's trie is walked
// like any other, and a node that does not resolve is 502 incomplete_walk —
// never a shorter apply, diff or merge.

import (
	"context"
	"errors"
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// withholdInterior removes from cs one interior node of root's trie and
// returns it.
func withholdInterior(t *testing.T, cs store.ContentStore, root hash.Hash) hash.Hash {
	t.Helper()
	node, ok := tree.LoadTrieNode(cs, root)
	if !ok {
		t.Fatal("rig: root not held")
	}
	for _, e := range node.Data {
		if e.IsLink() {
			cs.Remove(*e.Link)
			return *e.Link
		}
	}
	t.Fatal("rig: the root links to no interior node")
	return hash.Hash{}
}

func TestWalkContract_RevisionWalksFail(t *testing.T) {
	f := newAutoVersionFixture(t)
	drain(t, f)
	v, _ := remoteVersion(t, f, "w", 120, hash.Hash{})
	root := f.loadVersion(t, v).Root
	missing := withholdInterior(t, f.cs, root)

	if _, err := transcriptionDiff(f.cs, hash.Hash{}, root); !errors.Is(err, tree.ErrIncompleteWalk) {
		t.Errorf("transcriptionDiff over a withheld node: %v, want incomplete_walk", err)
	}
	empty, _ := tree.BuildTrie(f.cs, nil)
	_, _, _, err := trieMergeBindings(context.Background(), f.cs, newTestContextWithFixture(f), "data/", mergeOverride{},
		empty, empty, root, hash.Hash{}, v)
	if iw, ok := tree.AsIncompleteWalk(err); !ok || iw.Missing != missing || iw.DeclaredBy != root {
		t.Errorf("three-way merge over a withheld node: %v, want incomplete_walk missing %s declared by %s", err, missing, root)
	}
	resp := walkFailure("op", err)
	ed, _ := types.ErrorDataFromEntity(resp.Result)
	if resp.Status != 502 || ed.Code != "incomplete_walk" || ed.MissingHash != missing || ed.DeclaredBy != root {
		t.Errorf("walkFailure: %d %+v, want 502 incomplete_walk carrying the cut point", resp.Status, ed)
	}
}

// A checkout whose target trie does not resolve answers 502 and moves
// nothing: the diff runs before head advances.
func TestWalkContract_CheckoutMovesNothing(t *testing.T) {
	f := newAutoVersionFixture(t)
	drain(t, f)
	h := NewHandler()
	hctx := newTestContextWithFixture(f)
	ph := f.prefixHash("data/")
	v, _ := remoteVersion(t, f, "co", 120, hash.Hash{})
	if err := f.li.Set(branchPath(ph, "b"), v); err != nil {
		t.Fatal(err)
	}
	withholdInterior(t, f.cs, f.loadVersion(t, v).Root)
	headBefore, hadHead := f.head("data/")

	resp, err := h.Handle(context.Background(), makeRequest(t, hctx, "checkout", types.RevisionCheckoutParamsData{Prefix: "data/", Branch: "b"}))
	if err != nil {
		t.Fatal(err)
	}
	ed, _ := types.ErrorDataFromEntity(resp.Result)
	if resp.Status != 502 || ed.Code != "incomplete_walk" {
		t.Fatalf("checkout over a withheld node: %d %q, want 502 incomplete_walk", resp.Status, ed.Code)
	}
	if got, has := f.head("data/"); has != hadHead || got != headBefore {
		t.Errorf("a checkout that failed its walk moved head to %s", got)
	}
}
