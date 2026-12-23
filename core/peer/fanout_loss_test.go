package peer

import (
	"sync/atomic"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/store"
)

// TestFanOut_ASinkThatLosesAnEventIsTold is HOST-FILESYSTEM Am. 14 A14-2's
// "a drop is detected" at the fan-out: a sink whose buffer is full loses the
// event and its loss hook runs, once per event lost; a sink with room is not
// told. Red when fanOut counts the drop and calls no hook.
func TestFanOut_ASinkThatLosesAnEventIsTold(t *testing.T) {
	source := make(chan store.TreeChangeEvent)
	done := make(chan struct{})
	defer close(done)
	full := make(chan store.TreeChangeEvent) // no buffer, never drained
	roomy := make(chan store.TreeChangeEvent, 8)
	var lostFull, lostRoomy atomic.Int32
	stats := fanOut(source, done, []func(){
		func() { lostFull.Add(1) },
		func() { lostRoomy.Add(1) },
	}, full, roomy)
	for i := 0; i < 3; i++ {
		source <- store.TreeChangeEvent{Path: "/p/x"}
	}
	deadline := time.Now().Add(2 * time.Second)
	for lostFull.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := lostFull.Load(); got != 3 {
		t.Fatalf("the full sink's loss hook ran %d times, want 3 (drops counted: %d)", got, stats.SinkDrops(0))
	}
	if got := lostRoomy.Load(); got != 0 {
		t.Errorf("a sink with room was told of %d losses", got)
	}
}
