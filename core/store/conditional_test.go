package store

import (
	"errors"
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
)

func condHash(b byte) hash.Hash {
	h := hash.Hash{Algorithm: hash.AlgorithmSHA256}
	h.Digest[0] = b
	return h
}

func drainEvents(ch chan TreeChangeEvent) int {
	n := 0
	for {
		select {
		case <-ch:
			n++
		default:
			return n
		}
	}
}

// SetIfWithContext commits only while the path holds what the caller read
// (the zero hash: nothing), and a refusal commits nothing and fires nothing.
func TestNotifyingSetIfCommitsOnlyWhileExpected(t *testing.T) {
	events := make(chan TreeChangeEvent, 16)
	n := NewNotifyingLocationIndex(NewMemoryLocationIndex(), events, make(chan struct{}))
	x, y, z := condHash(1), condHash(2), condHash(3)

	if _, err := n.SetIfWithContext("p", x, y, nil); !isCas(err, true, hash.Hash{}) {
		t.Fatalf("expected x on an unbound path: %v, want CasError NotFound", err)
	}
	if _, err := n.SetIfWithContext("p", hash.Hash{}, x, nil); err != nil {
		t.Fatalf("expected nothing on an unbound path: %v", err)
	}
	if _, err := n.SetIfWithContext("p", hash.Hash{}, y, nil); !isCas(err, false, x) {
		t.Fatalf("expected nothing where x is bound: %v, want CasError Actual x", err)
	}
	if _, err := n.SetIfWithContext("p", z, y, nil); !isCas(err, false, x) {
		t.Fatalf("expected z where x is bound: %v, want CasError Actual x", err)
	}
	if got := drainEvents(events); got != 1 {
		t.Fatalf("%d events, want 1: a refused write fires none", got)
	}
	if _, err := n.SetIfWithContext("p", x, y, nil); err != nil {
		t.Fatalf("expected x where x is bound: %v", err)
	}
	if h, _ := n.Get("p"); h != y {
		t.Fatalf("p = %s, want y", h)
	}
	if got := drainEvents(events); got != 1 {
		t.Fatalf("%d events after the commit, want 1", got)
	}
}

// The condition is judged at the commit, not before the pre-bind hooks: a
// write that lands after the caller's read (here, inside a pre-bind hook,
// the last point before the commit) is not overwritten. This is the window
// an apply lost a put through at S5/5 (A-16c-1).
func TestNotifyingSetIfSeesAWriteThatLandedAfterTheRead(t *testing.T) {
	inner := NewMemoryLocationIndex()
	n := NewNotifyingLocationIndex(inner, make(chan TreeChangeEvent, 16), make(chan struct{}))
	x, live, target := condHash(1), condHash(2), condHash(3)
	if err := n.Set("p", x); err != nil {
		t.Fatal(err)
	}
	landed := false
	n.AddPreBindHook("test/land", func(evt TreeChangeEvent) func() {
		if !landed && evt.Hash == target {
			landed = true
			if err := inner.Set("p", live); err != nil {
				t.Fatal(err)
			}
		}
		return nil
	})
	if _, err := n.SetIfWithContext("p", x, target, nil); !isCas(err, false, live) {
		t.Fatalf("SetIf over a write that landed after the read: %v, want CasError Actual live", err)
	}
	if h, _ := n.Get("p"); !landed || h != live {
		t.Fatalf("p = %s (landed %v), want the live write", h, landed)
	}
}

// RemoveIfWithContext removes only while the path holds expected; a zero
// expected is met by an unbound path and removes nothing.
func TestNotifyingRemoveIfRemovesOnlyWhileExpected(t *testing.T) {
	events := make(chan TreeChangeEvent, 16)
	n := NewNotifyingLocationIndex(NewMemoryLocationIndex(), events, make(chan struct{}))
	x, y := condHash(1), condHash(2)

	if _, err := n.RemoveIfWithContext("p", hash.Hash{}, nil); err != nil {
		t.Fatalf("zero expected on an unbound path: %v", err)
	}
	if err := n.Set("p", x); err != nil {
		t.Fatal(err)
	}
	drainEvents(events)
	if _, err := n.RemoveIfWithContext("p", y, nil); !isCas(err, false, x) {
		t.Fatalf("expected y where x is bound: %v, want CasError Actual x", err)
	}
	if _, err := n.RemoveIfWithContext("p", hash.Hash{}, nil); !isCas(err, false, x) {
		t.Fatalf("zero expected where x is bound: %v, want CasError Actual x", err)
	}
	if got := drainEvents(events); got != 0 {
		t.Fatalf("%d events from refused removes, want 0", got)
	}
	if _, err := n.RemoveIfWithContext("p", x, nil); err != nil {
		t.Fatalf("expected x where x is bound: %v", err)
	}
	if n.Has("p") {
		t.Fatal("p still bound")
	}
	if got := drainEvents(events); got != 1 {
		t.Fatalf("%d events after the remove, want 1", got)
	}
}

// plainIndex hides the ConditionalWriter of the index it wraps.
type plainIndex struct{ LocationIndex }

// A wrapper over an index that cannot write conditionally refuses, and
// writes nothing: the caller needed the condition (fails closed).
func TestConditionalUnsupportedFailsClosed(t *testing.T) {
	x := condHash(1)
	for name, idx := range map[string]ConditionalWriter{
		"namespaced": NewNamespacedIndex(plainIndex{NewMemoryLocationIndex()}, testLocalNS),
		"overlay":    NewRequestOverlay(testLocalNS).Index(plainIndex{NewMemoryLocationIndex()}).(ConditionalWriter),
	} {
		if _, err := idx.SetIfWithContext("data/p", hash.Hash{}, x, nil); !errors.Is(err, ErrConditionalUnsupported) {
			t.Errorf("%s SetIf: %v, want ErrConditionalUnsupported", name, err)
		}
		if _, err := idx.RemoveIfWithContext("data/p", hash.Hash{}, nil); !errors.Is(err, ErrConditionalUnsupported) {
			t.Errorf("%s RemoveIf: %v, want ErrConditionalUnsupported", name, err)
		}
		if idx.(LocationIndex).Has("data/p") {
			t.Errorf("%s: a refused conditional write bound the path", name)
		}
	}
}

func isCas(err error, notFound bool, actual hash.Hash) bool {
	var c *CasError
	if !errors.As(err, &c) {
		return false
	}
	return c.NotFound == notFound && c.Actual == actual
}
