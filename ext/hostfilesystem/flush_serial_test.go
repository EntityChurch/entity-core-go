package hostfilesystem

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
)

// heldContextIndex is a contextual writer that holds its first write until
// released, counts writes in flight, and writes into the context it is handed
// as a cascade consumer does (the clock hook sets Clock).
type heldContextIndex struct {
	store.LocationIndex
	mu          sync.Mutex
	inFlight    int
	maxInFlight int
	ctxs        []*store.MutationContext
	clockSeen   [][]byte
	first       sync.Once
	inFirst     chan struct{}
	release     chan struct{}
}

func (x *heldContextIndex) enter(ctx *store.MutationContext) {
	x.mu.Lock()
	x.inFlight++
	if x.inFlight > x.maxInFlight {
		x.maxInFlight = x.inFlight
	}
	x.ctxs = append(x.ctxs, ctx)
	x.clockSeen = append(x.clockSeen, ctx.Clock)
	x.mu.Unlock()
	ctx.Clock = []byte{0x01}
	x.first.Do(func() {
		close(x.inFirst)
		<-x.release
	})
}

func (x *heldContextIndex) leave() {
	x.mu.Lock()
	x.inFlight--
	x.mu.Unlock()
}

func (x *heldContextIndex) SetWithContext(path string, h hash.Hash, ctx *store.MutationContext) (*store.CascadeResult, error) {
	x.enter(ctx)
	defer x.leave()
	return nil, x.LocationIndex.Set(path, h)
}

func (x *heldContextIndex) RemoveWithContext(path string, ctx *store.MutationContext) (hash.Hash, bool, *store.CascadeResult, error) {
	x.enter(ctx)
	defer x.leave()
	h, ok := x.LocationIndex.Get(path)
	x.LocationIndex.Remove(path)
	return h, ok, nil, nil
}

// TestWatcher_FlushesNeverOverlapAndEachWriteGetsItsOwnContext is W-02b-1:
// the event loop's final flush on cancel waits for a debounce flush that is
// mid-write, and no write sees context state a previous write's cascade left.
// Before, both flushes wrote through one shared MutationContext at once, which
// the race detector caught at the clock hook's write.
func TestWatcher_FlushesNeverOverlapAndEachWriteGetsItsOwnContext(t *testing.T) {
	h, hctx, dir := newTestHandler(t)
	idx := &heldContextIndex{LocationIndex: hctx.LocationIndex, inFirst: make(chan struct{}), release: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	t.Cleanup(func() { _ = h.Close() })
	// Registered after Close, so it runs before it: a failing check must not
	// leave the held write blocking Close.
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(idx.release) }) }
	t.Cleanup(release)
	if err := h.StartWatching(ctx, "test", hctx.Store, idx, hash.Hash{}); err != nil {
		t.Fatalf("StartWatching: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("first\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-idx.inFirst:
	case <-time.After(10 * time.Second):
		t.Fatal("no debounce flush reached the index")
	}

	// While the debounce flush is held mid-write, queue b.txt, then cancel:
	// the event loop's final flush takes b.txt.
	if err := os.WriteFile(filepath.Join(dir, "b.txt"), []byte("second\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	w := h.watchers["test"]
	h.mu.Unlock()
	deadline := time.Now().Add(10 * time.Second)
	for {
		w.mu.Lock()
		_, queued := w.pending["b.txt"]
		w.mu.Unlock()
		if queued {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("b.txt never reached the pending set")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	time.Sleep(300 * time.Millisecond)
	idx.mu.Lock()
	early := len(idx.ctxs)
	idx.mu.Unlock()
	if early != 1 {
		t.Fatalf("the final flush wrote while a debounce flush was mid-write: %d writes in flight-or-done, want 1", early)
	}
	release()

	deadline = time.Now().Add(10 * time.Second)
	for {
		if _, ok := hctx.LocationIndex.Get("host/filesystem/test/b.txt"); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("b.txt was never bound after the held flush finished")
		}
		time.Sleep(10 * time.Millisecond)
	}
	w.running.Wait()

	idx.mu.Lock()
	defer idx.mu.Unlock()
	if idx.maxInFlight != 1 {
		t.Errorf("writes in flight at once: %d, want 1", idx.maxInFlight)
	}
	for i, c := range idx.clockSeen {
		if c != nil {
			t.Errorf("write %d saw Clock %x a previous write's cascade set; want a fresh context", i, c)
		}
	}
	for i := 1; i < len(idx.ctxs); i++ {
		if idx.ctxs[i] == idx.ctxs[0] {
			t.Errorf("write %d shares write 0's MutationContext", i)
		}
	}
}
