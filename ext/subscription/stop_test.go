package subscription

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// W-23b-1 (workbench-go ROUTING-2026-11-23-b): a host closing its peer must be
// able to learn that the delivery shards have stopped touching the store.
// Cancelling the context is a request; Stop is the acknowledgement. The
// delivery here ignores its context, as a shard mid-iteration does, and Stop
// must not return until it has finished.
func TestStop_ReturnsOnlyAfterAnInFlightDeliveryHasReturned(t *testing.T) {
	engine, cs, _, identity := setupEngine(t)
	tokenHash := storeDeliveryToken(t, cs, identity)

	entered := make(chan struct{})
	release := make(chan struct{})
	var finished atomic.Bool
	engine.Deliver = func(ctx context.Context, req DeliveryRequest) error {
		close(entered)
		<-release
		time.Sleep(20 * time.Millisecond)
		finished.Store(true)
		return nil
	}
	registerTestSub(t, engine, types.SubscriptionData{
		SubscriptionID:     "sub-stop",
		Pattern:            "local/data/*",
		Events:             []string{"created"},
		DeliverURI:         "system/inbox/test",
		DeliverOperation:   "receive",
		SubscriberIdentity: identity.ContentHash,
		DeliverToken:       tokenHash,
		CreatedAt:          uint64(time.Now().UnixMilli()),
	})

	engine.StartDelivery(context.Background())
	engine.OnTreeChange(store.TreeChangeEvent{
		Path:       "local/data/file1",
		Hash:       hash.Hash{Algorithm: 0x00, Digest: hash.ExtendDigest([32]byte{1})},
		ChangeType: store.ChangeCreated,
	})
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the delivery never started")
	}

	short, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := engine.Stop(short); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Stop returned %v while a delivery was still in flight; want DeadlineExceeded", err)
	}

	close(release)
	if err := engine.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if !finished.Load() {
		t.Fatal("Stop returned before the in-flight delivery had returned")
	}
}

// Stop before StartDelivery, and a second Stop, return nil at once: a host's
// Close path calls it unconditionally.
func TestStop_IsSafeUnstartedAndTwice(t *testing.T) {
	engine, _, _, _ := setupEngine(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := engine.Stop(ctx); err != nil {
		t.Fatalf("Stop on an unstarted engine: %v", err)
	}
	engine.StartDelivery(context.Background())
	if err := engine.Stop(ctx); err != nil {
		t.Fatalf("first Stop: %v", err)
	}
	if err := engine.Stop(ctx); err != nil {
		t.Fatalf("second Stop: %v", err)
	}
}
