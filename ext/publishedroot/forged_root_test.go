package publishedroot

import (
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestPublisherSignsOnlyARootTheTrackerWrote is the reverse write's shape at
// the publisher (arch -24-a §2.4): the tracked-root path is a tree path like
// any other, so a principal holding put over it can bind a trie node of its
// own there, naming any hash this peer holds. Before the fix the publisher
// signed that node as the published root — and the closure served from it
// carried the named bytes to anyone — and the tracker took it as the base of
// every later incremental root, so the forged bucket stayed in each root it
// wrote.
//
// Now: the forged node is never signed, never reported as the tracked root,
// is replaced by a rebuild from the live tree at once, and a later root does
// not carry the hash it named.
func TestPublisherSignsOnlyARootTheTrackerWrote(t *testing.T) {
	kp, _ := crypto.Generate()
	pid := string(kp.PeerID())
	identity, _ := kp.IdentityEntity()
	cs := store.NewMemoryContentStore()
	_, _ = cs.Put(identity)
	events := make(chan store.TreeChangeEvent, 512)
	done := make(chan struct{})
	defer close(done)
	notifying := store.NewNotifyingLocationIndex(store.NewMemoryLocationIndex(), events, done)
	tracker := tree.NewRootTracker(cs, pid, nil)
	p := NewPublisher(cs, tracker, PrefixForLocalPeer, nil, WithDebounce(0))
	notifying.AddNamedSyncHook("root-tracker", tracker.OnTreeChange)
	notifying.AddNamedSyncHook("publisher", p.OnTreeChange)
	li := store.NewNamespacedIndex(notifying, pid)
	tracker.SetLocationIndex(li)
	tracker.SetLocalPeerID(pid, identity.ContentHash)
	if _, err := peer.InstallHandlerGrant(kp, identity, cs, li, "system/tree", tree.OwnCodeScope()); err != nil {
		t.Fatal(err)
	}
	tracker.Load()
	if err := p.SetupAuthority(li, kp, identity, true); err != nil {
		t.Fatal(err)
	}

	put := func(path, body string) hash.Hash {
		t.Helper()
		raw, _ := ecf.Encode(map[string]string{"body": body})
		e, err := entity.NewEntity("test/doc", cbor.RawMessage(raw))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = cs.Put(e)
		if err := li.Set(path, e.ContentHash); err != nil {
			t.Fatal(err)
		}
		return e.ContentHash
	}
	published := func() hash.Hash {
		t.Helper()
		cur, ok := p.Current()
		if !ok {
			return hash.Hash{}
		}
		pd, err := types.PublishedRootDataFromEntity(*cur)
		if err != nil {
			t.Fatal(err)
		}
		return pd.RootHash
	}
	settle := func(want func(hash.Hash) bool) hash.Hash {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if h := published(); want(h) {
				return h
			}
			time.Sleep(10 * time.Millisecond)
		}
		return published()
	}

	put("system/test/a", "a")
	legit, ok := tracker.Root(PrefixForLocalPeer)
	if !ok {
		t.Fatal("setup: the tracker built no root")
	}
	if got := settle(func(h hash.Hash) bool { return h == legit }); got != legit {
		t.Fatalf("setup: published %s, want the tracker's %s", got, legit)
	}

	// A hash this peer holds outside the published prefix.
	secret := put("data/secret", "not for publication")

	// The forged node: the legitimate root plus one bucket naming the secret,
	// bound at the tracked-root path as a principal's tree:put would bind it.
	forged, err := tree.TriePut(cs, legit, "leak", secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, in := tree.CollectNodeClosure(cs, forged)[secret]; !in {
		t.Fatal("setup: the forged node must name the secret")
	}
	rootPath := tree.RootStoragePath(PrefixForLocalPeer, pid)
	if err := li.Set(rootPath, forged); err != nil {
		t.Fatal(err)
	}

	time.Sleep(100 * time.Millisecond)
	if h := published(); h == forged {
		t.Fatal("the publisher signed a root the tracker did not write")
	}
	if h, ok := tracker.Root(PrefixForLocalPeer); ok && h == forged {
		t.Error("the tracker reports a root it did not write")
	}
	if h, _ := li.Get(rootPath); h == forged {
		t.Error("a binding the tracker did not write at its root path must be replaced by a rebuild")
	}

	// A later change: the tracker's next root is built from the live tree,
	// never on the forged node, and what is published does not carry it.
	put("system/test/b", "b")
	next, ok := tracker.Root(PrefixForLocalPeer)
	if !ok {
		t.Fatal("no tracked root after a change")
	}
	if _, in := tree.CollectNodeClosure(cs, next)[secret]; in {
		t.Fatal("the tracker built its next root on the forged node: the secret is in its closure")
	}
	got := settle(func(h hash.Hash) bool { return h == next })
	if got != next {
		t.Fatalf("published %s, want the tracker's %s", got, next)
	}
	if _, in := tree.CollectNodeClosure(cs, got)[secret]; in {
		t.Error("the published root's closure carries the secret")
	}
}
