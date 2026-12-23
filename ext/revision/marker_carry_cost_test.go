package revision

import (
	"fmt"
	"sync/atomic"
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

type readCountingStore struct {
	*store.MemoryContentStore
	gets atomic.Int64
}

func (c *readCountingStore) Get(h hash.Hash) (entity.Entity, bool) {
	c.gets.Add(1)
	return c.MemoryContentStore.Get(h)
}

// TestEmitDeletionMarkers_ACarriedMarkerDoesNotRebuildTheTrie: a marker the
// parent version carries is "removed" on every later version, since live
// never binds one. The version trie is live's with the removed paths put on
// it, the same root a rebuild gives, read along their paths only. Measured
// before (go -13-n §3a): every version after any delete rebuilt the whole
// trie. Mutation: CollectAllBindings + BuildTrie over live and the markers →
// 756 reads beyond the diff's 764 at 5000 entries, red.
func TestEmitDeletionMarkers_ACarriedMarkerDoesNotRebuildTheTrie(t *testing.T) {
	cs := &readCountingStore{MemoryContentStore: store.NewMemoryContentStore()}
	marker := types.CanonicalDeletionMarkerHash()
	if _, err := cs.Put(types.CanonicalDeletionMarker()); err != nil {
		t.Fatal(err)
	}
	var live []tree.Binding
	for i := 0; i < 5000; i++ {
		var h hash.Hash
		h.Digest[0], h.Digest[1], h.Digest[2] = byte(i), byte(i>>8), 3
		live = append(live, tree.Binding{Path: fmt.Sprintf("src/d%02d/f%04d.txt", i/100, i), Hash: h})
	}
	parentRoot, err := tree.BuildTrie(cs, append(append([]tree.Binding(nil), live...), tree.Binding{Path: "gone.txt", Hash: marker}))
	if err != nil {
		t.Fatal(err)
	}
	var added hash.Hash
	added.Digest[0] = 0xAD
	live = append(live, tree.Binding{Path: "new.txt", Hash: added})
	liveRoot, err := tree.BuildTrie(cs, live)
	if err != nil {
		t.Fatal(err)
	}
	// TrieDiff walks every unchanged subtree to count it, so it reads the
	// whole trie on its own; what is asserted is the reading beyond it.
	cs.gets.Store(0)
	if _, _, _, _, err := tree.TrieDiff(cs, parentRoot, liveRoot); err != nil {
		t.Fatal(err)
	}
	diffReads := cs.gets.Load()
	cs.gets.Store(0)
	got, err := emitDeletionMarkers(cs, parentRoot, liveRoot, nil, "p/", types.RevisionConfigData{})
	if err != nil {
		t.Fatal(err)
	}
	reads := cs.gets.Load()
	want, err := tree.BuildTrie(store.NewMemoryContentStore(), append(append([]tree.Binding(nil), live...), tree.Binding{Path: "gone.txt", Hash: marker}))
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("version root %s, want the rebuild's %s", got, want)
	}
	if reads-diffReads > 50 {
		t.Errorf("%d store reads beyond TrieDiff's %d to carry one marker in a 5000-entry folder: the version trie was rebuilt", reads-diffReads, diffReads)
	}
}
