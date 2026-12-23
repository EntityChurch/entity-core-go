package hostfilesystem

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
)

// heldFileStore blocks the first file record's Put until released, so a test
// can hold a watcher flush mid-write.
type heldFileStore struct {
	store.ContentStore
	once    sync.Once
	inPut   chan struct{}
	release chan struct{}
}

func (s *heldFileStore) Put(e entity.Entity) (hash.Hash, error) {
	if e.Type == TypeBundleFile {
		s.once.Do(func() {
			close(s.inPut)
			<-s.release
		})
	}
	return s.ContentStore.Put(e)
}

// TestHandlerClose_WaitsForAFlushInFlight is W-25c-4 at local files: Close
// returns only after a watcher flush that is mid-write has finished, so an
// owner can close the store after Close. Before, Close cancelled and returned,
// and the flush kept writing into a store being closed under it.
func TestHandlerClose_WaitsForAFlushInFlight(t *testing.T) {
	h, hctx, dir := newTestHandler(t)
	held := &heldFileStore{ContentStore: hctx.Store, inPut: make(chan struct{}), release: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := h.StartWatching(ctx, "test", held, hctx.LocationIndex, hash.Hash{}); err != nil {
		t.Fatalf("StartWatching: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("written after the watch began\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-held.inPut:
	case <-time.After(10 * time.Second):
		t.Fatal("no flush reached the store")
	}
	closed := make(chan struct{})
	go func() { _ = h.Close(); close(closed) }()
	select {
	case <-closed:
		t.Fatal("Close returned while a watcher flush was still writing to the store")
	case <-time.After(200 * time.Millisecond):
	}
	close(held.release)
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("Close did not return after the flush finished")
	}
}
