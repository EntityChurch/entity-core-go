package handler

import "go.entitychurch.org/entity-core-go/core/hash"

// DefaultFrameBudget is the response frame budget when the dispatch carries no
// connection that reports one (V7 §1.1.4).
const DefaultFrameBudget uint64 = 16 * 1024 * 1024

// FrameBudget is the connection's configured frame budget for this dispatch,
// read from ConnectionState's EffectiveFrameBudget, or DefaultFrameBudget.
func FrameBudget(hctx *HandlerContext) uint64 {
	if hctx != nil && hctx.ConnectionState != nil {
		if c, ok := hctx.ConnectionState.(interface{ EffectiveFrameBudget() uint64 }); ok {
			return c.EffectiveFrameBudget()
		}
	}
	return DefaultFrameBudget
}

// Response-envelope reserve: the envelope and error structure, and per hash
// the bytes it costs in the result's lists and as an included map key
// (a 33-byte hash and its CBOR framing, twice).
const (
	budgetEnvelopeMargin uint64 = 64 * 1024
	budgetPerHash        uint64 = 80
)

// BudgetSplit answers a request that names hashes within a connection's frame
// budget, per PROPOSAL-A-RESPONSE-THAT-STOPS-AT-THE-FRAME-BUDGET-DEFERS-THE-
// REST-AND-MISSING-STAYS-TERMINAL DRAFT 2: every requested hash lands in
// exactly one of Found, Missing or Deferred (D-1); an entity that alone
// exceeds the budget is in Missing and TooLarge and the response goes on
// (D-2, D-5); once one held entity does not fit, every later held one is
// Deferred, in request order, so two identical requests answer identically.
//
// The caller walks the request in order and, for each hash, calls NotServed
// (not held, not admitted, not in the trie) or, when Overflowed is false,
// Offer with the entity's encoded size; when Overflowed is true it calls
// Defer for a held hash without encoding it.
type BudgetSplit struct {
	Found, Missing, Deferred, TooLarge []hash.Hash

	limit, running uint64
	overflowed     bool
}

// NewBudgetSplit sizes a split for a request of `requested` hashes on a
// connection whose frame budget is `budget`.
func NewBudgetSplit(budget uint64, requested int) *BudgetSplit {
	reserve := budgetEnvelopeMargin + budgetPerHash*uint64(requested)
	limit := uint64(1)
	if budget > reserve+1 {
		limit = budget - reserve
	}
	return &BudgetSplit{
		Found:   make([]hash.Hash, 0, requested),
		Missing: make([]hash.Hash, 0),
		limit:   limit,
	}
}

// NotServed records a hash this responder does not serve for this request.
func (b *BudgetSplit) NotServed(h hash.Hash) { b.Missing = append(b.Missing, h) }

// Limit is the byte budget for included entities.
func (b *BudgetSplit) Limit() uint64 { return b.limit }

// Overflowed reports whether a held entity has already failed to fit.
func (b *BudgetSplit) Overflowed() bool { return b.overflowed }

// Defer records a held hash left out at the budget.
func (b *BudgetSplit) Defer(h hash.Hash) { b.Deferred = append(b.Deferred, h) }

// Offer decides one held entity of encoded size `size`. It returns true when
// the caller includes it. An entity larger than the whole budget is Missing
// and TooLarge; one that does not fit after what is already included is
// Deferred, and so is every held entity after it.
func (b *BudgetSplit) Offer(h hash.Hash, size uint64) bool {
	if b.overflowed {
		b.Defer(h)
		return false
	}
	if size > b.limit {
		b.Missing = append(b.Missing, h)
		b.TooLarge = append(b.TooLarge, h)
		return false
	}
	if b.running+size > b.limit {
		b.overflowed = true
		b.Defer(h)
		return false
	}
	b.running += size
	b.Found = append(b.Found, h)
	return true
}
