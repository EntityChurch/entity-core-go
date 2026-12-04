package capability

import (
	"fmt"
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
	// DefaultSkewMs is S's RECOMMENDED value (S-5): 30 s.
	DefaultSkewMs uint64 = 30_000
	// MaxSkewMs is S_MAX, a protocol constant (S-5): no peer declares more.
	MaxSkewMs uint64 = 300_000
)

var (
	clockMu   sync.RWMutex
	skewMs    = DefaultSkewMs
	nowFn     = func() uint64 { return uint64(time.Now().UnixMilli()) }
	discardFn = func() uint64 { return 0 }
)

// DiscardRecord is R (core rev 5 S-5): the highest end + S_MAX of anything
// this peer has actually discarded. Expiry is judged on max(F, R), so a
// discarded record, marker or floor stays expired whatever the wall clock
// does. 0 until a peer installs its clocks (SetDiscardRecord).
func DiscardRecord() uint64 {
	clockMu.RLock()
	defer clockMu.RUnlock()
	return discardFn()
}

// SetDiscardRecord installs R's source — the peer's durable discard record.
// It is process-wide, as F's seam is; a process that runs several peers shares
// the highest, which can only refuse earlier.
func SetDiscardRecord(fn func() uint64) (restore func()) {
	clockMu.Lock()
	prev := discardFn
	discardFn = fn
	clockMu.Unlock()
	return func() {
		clockMu.Lock()
		discardFn = prev
		clockMu.Unlock()
	}
}

// FreshnessNow is F, the verifier's freshness clock, in ms since the Unix
// epoch. Until S-5's durable high-water clock lands this is the wall clock;
// SetFreshnessClock is the seam that clock (and the check set's declared clock
// seam, K-21/K-24) replaces it through.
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
	// NotYetValid: F < start − S. Wire: 403 capability_not_yet_valid
	// (401 stale_request for a request).
	NotYetValid
	// PastEnd: F ≥ end + S, or the interval is empty. Wire: 403
	// capability_expired (401 stale_request for a request).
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
// with skew s. A nil end has no upper bound. Not-yet-valid is judged on F;
// expired on max(F, R) (core rev 5 S-5): R, the discard record, never
// decreases, so what was discarded stays expired after any clock step.
func ValidityAt(start uint64, end *uint64, f, s uint64) Validity {
	if end != nil && start >= *end {
		return PastEnd
	}
	if f+s < start {
		return NotYetValid
	}
	if end != nil && max(f, DiscardRecord()) >= *end+s {
		return PastEnd
	}
	return Valid
}

// CapabilityValidity is the predicate for a capability or chain link: start is
// not_before when present, else created_at; end is expires_at.
func CapabilityValidity(c types.CapabilityTokenData, f, s uint64) Validity {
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

// MayMint reports whether this peer may mint or sign a time-bounded statement
// now (core rev 5 S-5): never while F < R, when its clock is provably behind
// what it has already discarded — whatever it stamped would be expired on its
// own predicate.
func MayMint() bool { return FreshnessNow() >= DiscardRecord() }
