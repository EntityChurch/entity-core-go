package capability

import (
	"fmt"
	"runtime"
	"sync"
	"time"

	"go.entitychurch.org/entity-core-go/core/types"
)

// Core post-0.8.3.25 rev 3 S-8 — one validity predicate for every
// time-bounded statement, on the verifier's clock:
//
//	valid  ⇔  start < end  ∧  start − S ≤ F < end + S
//
// F is the verifier's freshness clock and S its declared skew (S ≤ S_MAX).
// For a capability or chain link, start = not_before if present else
// created_at, and end = expires_at (absent: no end). Below start − S is not yet
// valid; at or past end + S is expired; start ≥ end is an empty interval, valid
// at no instant (CAP-6 rule 2: ttl_ms 0 never authorizes).
//
// It replaces four rules: §5.5's `expires_at < t`, §5.6's `now >= expires_at`
// (this file's previous Expired), §6.2's `expires_at + δ < t` with a deployment
// δ (W7 Knob 3 — S is that tolerance now, declared once and bounded), and S-5's
// request deadline. Every "is this capability currently valid" gate routes
// through CapabilityValidity; do not re-inline a comparison — it has been
// wrong before (TestValidityBoundaries_K24).

const (
	// DefaultSkewMs is S's RECOMMENDED value (S-8): 30 s.
	DefaultSkewMs uint64 = 30_000
	// MaxSkewMs is S's protocol maximum (S-8): no peer declares more.
	MaxSkewMs uint64 = 300_000
)

var (
	clockMu sync.RWMutex
	skewMs  = DefaultSkewMs
	nowFn   = func() uint64 { return uint64(time.Now().UnixMilli()) }
)

// FreshnessNow is the verifier's clock (S-8's `now`), in ms since the Unix
// epoch: the wall clock. SetFreshnessClock is the seam tests replace it
// through. It is the only clock the core reads (rev 13 §0.4).
func FreshnessNow() uint64 {
	clockMu.RLock()
	defer clockMu.RUnlock()
	return nowFn()
}

// Skew is S, this peer's declared clock skew in ms.
func Skew() uint64 {
	clockMu.RLock()
	defer clockMu.RUnlock()
	return skewMs
}

// SetSkew declares S. A value above S_MAX is refused, never clamped: a peer
// that asked for more tolerance than the protocol allows has misconfigured
// itself and should hear so.
func SetSkew(ms uint64) error {
	if ms > MaxSkewMs {
		return fmt.Errorf("skew %d ms exceeds S_MAX %d ms", ms, MaxSkewMs)
	}
	clockMu.Lock()
	skewMs = ms
	clockMu.Unlock()
	return nil
}

// SetFreshnessClock replaces F's source and returns a function restoring the
// previous one.
func SetFreshnessClock(fn func() uint64) (restore func()) {
	clockMu.Lock()
	prev := nowFn
	nowFn = fn
	clockMu.Unlock()
	return func() {
		clockMu.Lock()
		nowFn = prev
		clockMu.Unlock()
	}
}

// Validity is the predicate's verdict.
type Validity uint8

const (
	// Valid: start − S ≤ F < end + S and start < end.
	Valid Validity = iota
	// NotYetValid: F < start − S. Wire: 403 capability_not_yet_valid.
	NotYetValid
	// PastEnd: F ≥ end + S, or the interval is empty. Wire: 403
	// capability_expired.
	PastEnd
)

func (v Validity) String() string {
	switch v {
	case Valid:
		return "valid"
	case NotYetValid:
		return "not yet valid"
	default:
		return "expired"
	}
}

// ValidityAt evaluates the predicate for the interval [start, end) at F = f
// with skew s. A nil end has no upper bound.
func ValidityAt(start uint64, end *uint64, f, s uint64) Validity {
	if end != nil && start >= *end {
		return PastEnd
	}
	if f+s < start {
		return NotYetValid
	}
	if end != nil && f >= *end+s {
		return PastEnd
	}
	return Valid
}

// CapabilityValidity is the predicate for a capability or chain link, in
// §5.5's order (post-0.8.4 -E E6): a created_at later than F + S is not yet
// valid whatever its not_before; then ValidityAt's empty interval, start − S
// and end + S tests, with start not_before when present, else created_at,
// and end expires_at. The created_at test ran last, in linkValidity only,
// until 2026-12-06, so a future-dated link with an expired interval answered
// capability_expired.
func CapabilityValidity(c types.CapabilityTokenData, f, s uint64) Validity {
	if c.CreatedAt > f+s {
		return NotYetValid
	}
	start := c.CreatedAt
	if c.NotBefore != nil {
		start = *c.NotBefore
	}
	return ValidityAt(start, c.ExpiresAt, f, s)
}

// CapabilityValidNow is CapabilityValidity on this peer's clock and skew.
func CapabilityValidNow(c types.CapabilityTokenData) Validity {
	return CapabilityValidity(c, FreshnessNow(), Skew())
}

// AwaitClockPast blocks until F reads later than at, and fails when it has not
// within maxWait of real time: a clock that does not advance cannot give a mint
// a created_at later than a start instant (core -K DRAFT 3 §3.4), and a start
// that proceeded anyway would be the K5 widening with nothing to show for it.
func AwaitClockPast(at uint64, maxWait time.Duration) error {
	deadline := time.Now().Add(maxWait)
	for FreshnessNow() <= at {
		if time.Now().After(deadline) {
			return fmt.Errorf("the clock did not pass the start instant %d within %s: no root minted now would differ from one minted before the start (core -K §3.4)", at, maxWait)
		}
		runtime.Gosched()
	}
	return nil
}
