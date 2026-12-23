package store

import (
	"sync/atomic"
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
)

// TestNotifying_AHeadDropRunsTheDropHook is HOST-FILESYSTEM Am. 14 A14-2's
// "a drop is detected" at the head of the pipeline: emit on a full events
// channel drops the event after the binding commits, and the drop hook runs
// for it. Red when emit only counts the drop.
func TestNotifying_AHeadDropRunsTheDropHook(t *testing.T) {
	events := make(chan TreeChangeEvent, 1)
	n := NewNotifyingLocationIndex(NewMemoryLocationIndex(), events, make(chan struct{}))
	var drops atomic.Int32
	n.SetDropHook(func() { drops.Add(1) })
	h := hash.Hash{Algorithm: 0}
	h.Digest[0] = 1
	for _, p := range []string{"/p/a", "/p/b", "/p/c"} {
		_ = n.Set(p, h)
	}
	if got, want := int32(n.DroppedEvents()), drops.Load(); got == 0 || got != want {
		t.Fatalf("dropped %d events, the hook ran %d times; want at least one drop and one run per drop", got, want)
	}
	if _, ok := n.Get("/p/c"); !ok {
		t.Error("a dropped event's binding did not commit")
	}
}
