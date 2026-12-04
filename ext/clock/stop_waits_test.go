package clock

import (
	"context"
	"sync"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// heldTickStore blocks the first tick's Put until released, so a test can
// hold a tick mid-write.
type heldTickStore struct {
	store.ContentStore
	once    sync.Once
	inPut   chan struct{}
	release chan struct{}
}

func (s *heldTickStore) Put(e entity.Entity) (hash.Hash, error) {
	if e.Type == types.TypeClockTick {
		s.once.Do(func() {
			close(s.inPut)
			<-s.release
		})
	}
	return s.ContentStore.Put(e)
}

// TestStopWaitsForATickInFlight is W-25c-4 at the clock: Stop returns only
// after a tick that is mid-write has finished, so an owner can close the store
// after Stop. A cancel alone returns while the write is still running.
func TestStopWaitsForATickInFlight(t *testing.T) {
	interval := uint64(10)
	h := newTickHandler(t, &interval)
	held := &heldTickStore{ContentStore: h.cs, inPut: make(chan struct{}), release: make(chan struct{})}
	h.SetupAdvancement(held, h.li, "peer-1", hash.Hash{}, nil)

	h.StartTicking(context.Background())
	select {
	case <-held.inPut:
	case <-time.After(5 * time.Second):
		t.Fatal("no tick reached the store")
	}
	stopped := make(chan error, 1)
	go func() { stopped <- h.Stop(context.Background()) }()
	select {
	case <-stopped:
		t.Fatal("Stop returned while a tick was still writing to the store")
	case <-time.After(200 * time.Millisecond):
	}
	close(held.release)
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatalf("Stop: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not return after the tick finished")
	}
}

// TestStopWithoutTickingReturns: Stop on a handler that never ticked returns.
func TestStopWithoutTickingReturns(t *testing.T) {
	h := newTickHandler(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := h.Stop(ctx); err != nil {
		t.Fatalf("Stop with no tick loop: %v", err)
	}
}
