package publishedroot

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Companion DRAFT 10 §4, "reachable after it verifies", at the TREE publish
// site. Satisfaction mode (GUIDE-CONFORMANCE §5.2b.1, no knob exists): no
// conformance client can hold a peer between its keep and its bind, so the
// row is in-process. A reader that sees the head the moment its binding
// commits, before anything else runs, finds the root's signature at the
// publisher's pointer, on every publish.
//
// Mutation, executed 2026-11-01: the order reversed in Publish (the head
// bound, then the signature kept) → red, every read 404 at the pointer.
func TestCompanionD10_APublishedRootIsNotReachableBeforeItVerifies(t *testing.T) {
	cs := store.NewMemoryContentStore()
	li := store.NewNotifyingLocationIndex(store.NewMemoryLocationIndex(), make(chan store.TreeChangeEvent, 64), nil)
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	identity, err := kp.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	cs.Put(identity)
	p := NewPublisher(cs, tree.NewRootTracker(cs, string(kp.PeerID()), nil), PrefixForLocalPeer, nil)
	if err := p.SetupAuthority(li, kp, identity, false); err != nil {
		t.Fatal(err)
	}

	head := types.PublishedRootStoragePath()
	var reads, found int
	li.AddCommitObserver(func(evt store.TreeChangeEvent) {
		if evt.Path != head || evt.Hash.IsZero() {
			return
		}
		reads++
		if _, ok := li.Get(types.LocalSignaturePath(evt.Hash)); ok {
			found++
		}
	})
	for i := byte(1); i <= 3; i++ {
		if _, err := p.Publish(fakeRoot(i)); err != nil {
			t.Fatalf("publish %d: %v", i, err)
		}
	}
	if reads != 3 || found != reads {
		t.Fatalf("a reader at the head's binding: %d reads, %d found the root's signature; want every head's signature kept before the head is bound", reads, found)
	}
}
