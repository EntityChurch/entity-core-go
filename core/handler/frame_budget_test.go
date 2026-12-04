package handler

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
)

func hn(n byte) hash.Hash { h := hash.Hash{}; h.Digest[0] = n; return h }

// TestBudgetSplit_EveryHashOnceInRequestOrder is the frame-budget proposal
// DRAFT 2's D-1, D-2 and D-5 on the split alone: each requested hash lands in
// exactly one list; a hash not served is missing at every budget; one alone
// over the budget is missing and too_large and the split goes on; after the
// first held entity that does not fit, every held one is deferred in order.
func TestBudgetSplit_EveryHashOnceInRequestOrder(t *testing.T) {
	const n = 6
	reserve := budgetEnvelopeMargin + budgetPerHash*n
	b := NewBudgetSplit(reserve+100, n)
	if b.Limit() != 100 {
		t.Fatalf("limit %d, want 100", b.Limit())
	}
	// 1: alone over the budget. 2: fits. 3: not held. 4: overflows.
	// 5: not held after the overflow. 6: held after the overflow.
	if b.Offer(hn(1), 101) {
		t.Fatal("an entity over the whole budget must not be included")
	}
	if !b.Offer(hn(2), 60) {
		t.Fatal("an entity that fits must be included (D-2: the response makes progress)")
	}
	b.NotServed(hn(3))
	if b.Offer(hn(4), 50) {
		t.Fatal("an entity past the remaining budget must not be included")
	}
	if !b.Overflowed() {
		t.Fatal("the split must record the overflow")
	}
	b.NotServed(hn(5))
	b.Defer(hn(6))

	eq := func(name string, got []hash.Hash, want ...byte) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("%s: %d hashes, want %d", name, len(got), len(want))
		}
		for i := range want {
			if got[i] != hn(want[i]) {
				t.Fatalf("%s[%d] wrong", name, i)
			}
		}
	}
	eq("found", b.Found, 2)
	eq("missing", b.Missing, 1, 3, 5)
	eq("too_large", b.TooLarge, 1)
	eq("deferred", b.Deferred, 4, 6)

	// After the overflow Offer defers without sizing.
	if b.Offer(hn(7), 1) {
		t.Fatal("after an overflow nothing more is included")
	}
	eq("deferred", b.Deferred, 4, 6, 7)
}

// TestBudgetSplit_ABudgetBelowTheReserveStillDecides: a budget the reserve
// exceeds gives a limit of 1 byte, so every entity is too_large; the split
// never panics or underflows.
func TestBudgetSplit_ABudgetBelowTheReserveStillDecides(t *testing.T) {
	b := NewBudgetSplit(10, 3)
	if b.Limit() != 1 {
		t.Fatalf("limit %d, want 1", b.Limit())
	}
	b.Offer(hn(1), 2)
	if len(b.TooLarge) != 1 || len(b.Found) != 0 {
		t.Fatalf("found=%d too_large=%d", len(b.Found), len(b.TooLarge))
	}
}

type budgetState struct{ b uint64 }

func (s budgetState) EffectiveFrameBudget() uint64 { return s.b }

func TestFrameBudget_ReadsTheConnection(t *testing.T) {
	if FrameBudget(nil) != DefaultFrameBudget || FrameBudget(&HandlerContext{}) != DefaultFrameBudget {
		t.Fatal("no connection: the default")
	}
	if FrameBudget(&HandlerContext{ConnectionState: budgetState{1234}}) != 1234 {
		t.Fatal("the connection's budget must be read")
	}
}
