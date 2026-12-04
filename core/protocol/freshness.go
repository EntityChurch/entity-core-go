package protocol

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Core post-0.8.3.25 S-5 (rev 5): a signed request names its receiver and its
// lifetime, its deadline is a function of its signed bytes alone, every bound
// refuses rather than shortens, and an admitted request is recorded so it is
// never executed twice. Enforced on a session; a plaintext connection keeps
// the landed rules until the cohort builds S-5.

const (
	// WDefaultMs is W_DEFAULT, a protocol constant: the lifetime of a request
	// with no expires_at.
	WDefaultMs uint64 = 300_000
	// SMaxMs is S_MAX, a protocol constant: no peer declares more skew, and
	// every discard is keyed on it.
	SMaxMs = capability.MaxSkewMs
	// maxRequestIDLen bounds request_id on any EXECUTE.
	maxRequestIDLen = 128
	// rho is ρ: D advances toward F at most ρ × the monotonic time elapsed.
	rho = 2
	// buildTimeMs is R's and D's first value: this implementation's build
	// time or later, never 0 (2026-10-07T00:00:00Z).
	buildTimeMs uint64 = 1_791_331_200_000
)

// FreshnessBounds is what a receiver declares (its hello's `freshness`): W
// for an author with no policy entry, W_max for one whose policy extends it,
// and S. W_DEFAULT ≤ W ≤ W_max and S ≤ S_MAX.
type FreshnessBounds struct {
	W, WMax, S uint64
	// PerAuthor and Total bound the records an identity can claim (§5.2).
	PerAuthor, Total int
}

// DefaultFreshnessBounds are the RECOMMENDED values.
//
// A record lives at least deadline + S_MAX (10 minutes for a request with no
// expires_at), so the per-author bound is an author's request rate × that
// span: 65,536 admits ~100 requests a second, sustained.
var DefaultFreshnessBounds = FreshnessBounds{W: 300_000, WMax: 7 * 24 * 3_600_000, S: capability.DefaultSkewMs, PerAuthor: 65_536, Total: 262_144}

// Durable homes of the clocks and the records, in the peer's private
// LocalState — never the tree, which is served and published.
const (
	clockRKey   = "s5/clock/R"
	clockDKey   = "s5/clock/D"
	recordsRoot = "s5/req/"
)

func u64(b []byte) uint64 {
	if len(b) != 8 {
		return 0
	}
	return binary.BigEndian.Uint64(b)
}

func b64(v uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	return b[:]
}

// Clocks holds F, R and D (S-5 rev 5). F is the wall clock. R is the highest
// end + S_MAX of anything actually discarded: durable, never decreases, raised
// before the discard that raises it. D gates discards only: it advances
// toward F by at most ρ × monotonic time elapsed since this process started
// (Go's monotonic clock does not count suspend), never past F, and does not
// move at start.
type Clocks struct {
	mu   sync.Mutex
	ls   store.LocalState
	r, d uint64
	d0   uint64
	m0   time.Time
	now  func() uint64
	// monoExtra is monotonic time added by the clock seam's `elapse` (core
	// rev 6 §7, system/validate/clock) — conformance mode only.
	monoExtra time.Duration
}

// NewClocks loads R and D from their durable homes (first values: build
// time) and anchors D's advance at this process's start.
func NewClocks(ls store.LocalState) *Clocks {
	if ls == nil {
		ls = store.NewMemoryLocalState()
	}
	c := &Clocks{ls: ls, m0: time.Now(), now: capability.FreshnessNow}
	c.r = max(c.load(clockRKey), buildTimeMs)
	c.d = max(c.load(clockDKey), buildTimeMs)
	c.d0 = c.d
	return c
}

func (c *Clocks) load(key string) uint64 {
	v, _ := c.ls.GetState(key)
	return u64(v)
}

func (c *Clocks) store(key string, ms uint64) error { return c.ls.PutState(key, b64(ms)) }

// F is the validity clock.
func (c *Clocks) F() uint64 { return c.now() }

// R is the discard record.
func (c *Clocks) R() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.r
}

// D is the discard guard, advanced to now.
func (c *Clocks) D() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.advanceLocked()
}

func (c *Clocks) advanceLocked() uint64 {
	elapsed := uint64((time.Since(c.m0) + c.monoExtra).Milliseconds())
	c.d = max(c.d, min(c.F(), c.d0+rho*elapsed))
	return c.d
}

// LowerD is the operator's remedy for a wrong authenticated jump: D may be
// lowered to any value ≥ R; no discard relied on more.
func (c *Clocks) LowerD(to uint64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if to < c.r {
		return fmt.Errorf("D may not go below R (%d)", c.r)
	}
	c.d, c.d0, c.m0 = to, to, time.Now()
	return c.store(clockDKey, to)
}

// discardable reports whether something ending at end may be discarded now
// (D ≥ end + S_MAX), and if so raises R durably first.
func (c *Clocks) discardable(end uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.advanceLocked() < end+SMaxMs {
		return false
	}
	if r := end + SMaxMs; r > c.r {
		if c.store(clockRKey, r) != nil {
			return false
		}
		c.r = r
	}
	_ = c.store(clockDKey, c.d)
	return true
}

// MayMint reports whether a time-bounded statement may be minted or signed
// now: never while F < R, when this peer's clock is provably behind what it
// has already discarded.
func (c *Clocks) MayMint() bool { return c.F() >= c.R() }

// requestRecords is the at-most-once set: (author, request_id) → deadline,
// durable in the tree under recordsRoot before the request's first effect.
type requestRecords struct {
	mu       sync.Mutex
	loaded   bool
	byAuthor map[hash.Hash]map[string]uint64
	total    int
}

func recordPath(author hash.Hash, requestID string) string {
	return recordsRoot + hex.EncodeToString(author.Bytes()) + "/" + recordKey(requestID)[1:]
}

func (d *Dispatcher) records() *requestRecords {
	d.recOnce.Do(func() { d.rec = &requestRecords{byAuthor: map[hash.Hash]map[string]uint64{}} })
	return d.rec
}

// load rebuilds the in-memory index from the durable records once.
func (r *requestRecords) load(ls store.LocalState) {
	if r.loaded {
		return
	}
	r.loaded = true
	for _, k := range ls.ListState(recordsRoot) {
		rel := k[len(recordsRoot):]
		if len(rel) != 66+1+64 {
			continue
		}
		raw, err := hex.DecodeString(rel[:66])
		if err != nil {
			continue
		}
		author, err := hash.FromBytes(raw)
		if err != nil {
			continue
		}
		v, _ := ls.GetState(k)
		m := r.byAuthor[author]
		if m == nil {
			m = map[string]uint64{}
			r.byAuthor[author] = m
		}
		m["#"+rel[67:]] = u64(v)
		r.total++
	}
}

func recordKey(requestID string) string {
	sum := sha256.Sum256([]byte(requestID))
	return "#" + hex.EncodeToString(sum[:])
}

// freshnessCheck is S-5's freshness step, run after the signature and before
// the chain: the deadline is expires_at or issued_at + W_DEFAULT; a lifetime
// past the bound that applies is refused carrying the bound; a request
// outside the validity predicate is refused carrying now. Both refusals are
// 401 stale_request. ok=false means the request is refused with resp.
func (d *Dispatcher) freshnessCheck(execData types.ExecuteData) (resp *entity.Envelope, deadline uint64, ok bool) {
	b := d.freshnessBounds()
	deadline = execData.IssuedAt + WDefaultMs
	if execData.ExpiresAt != nil {
		deadline = *execData.ExpiresAt
	}
	bound := b.W
	if d.authorHasPolicy(execData.Author) {
		bound = b.WMax
	}
	c := d.clocks()
	// Core rev 6 S-5: every stale_request carries `now`; a lifetime refusal
	// also carries `bound`, so a sender tells the two apart by bound's presence.
	if deadline > execData.IssuedAt && deadline-execData.IssuedAt > bound {
		e, _ := d.makeStaleResponse(execData.RequestID, fmt.Sprintf("the request's lifetime %d ms exceeds this peer's bound for it, %d ms — refused, never shortened (S-5)", deadline-execData.IssuedAt, bound), c.F(), bound)
		return &e, 0, false
	}
	if v := capability.ValidityAt(execData.IssuedAt, &deadline, c.F(), b.S); v != capability.Valid {
		e, _ := d.makeStaleResponse(execData.RequestID, "the request is "+v.String()+" on this peer's clock (S-5)", c.F(), 0)
		return &e, 0, false
	}
	return nil, deadline, true
}

// admitRecord is S-5's repeat and capacity steps, after every authorization
// step: a recorded (author, request_id) is 409 duplicate_request_id; past the
// per-author bound 429 rate_limited; past the total, an author with no policy
// entry 503 service_unavailable. A live record is never evicted. The record
// is durable before the request's first effect.
func (d *Dispatcher) admitRecord(execData types.ExecuteData, deadline uint64) (*entity.Envelope, bool) {
	r := d.records()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.load(d.localState())
	key := recordKey(execData.RequestID)
	m := r.byAuthor[execData.Author]
	if _, dup := m[key]; dup {
		e, _ := d.makeErrorResponse(execData.RequestID, 409, "duplicate_request_id", "this (author, request_id) was admitted before; a recorded request is never executed twice (S-5)")
		return &e, false
	}
	b := d.freshnessBounds()
	if len(m) >= b.PerAuthor || r.total >= b.Total {
		d.sweepRecordsLocked(r)
		m = r.byAuthor[execData.Author]
	}
	if len(m) >= b.PerAuthor {
		e, _ := d.makeErrorResponse(execData.RequestID, 429, "rate_limited", "this author's request-record bound is reached (S-5)")
		return &e, false
	}
	if r.total >= b.Total && !d.authorHasPolicy(execData.Author) {
		e, _ := d.makeErrorResponse(execData.RequestID, 503, "service_unavailable", "this peer's request-record bound is reached (S-5)")
		return &e, false
	}
	if err := d.localState().PutState(recordPath(execData.Author, execData.RequestID), b64(deadline)); err != nil {
		e, _ := d.makeErrorResponse(execData.RequestID, 503, "service_unavailable", "the request could not be recorded durably: "+err.Error())
		return &e, false
	}
	if m == nil {
		m = map[string]uint64{}
		r.byAuthor[execData.Author] = m
	}
	m[key] = deadline
	r.total++
	return nil, true
}

// sweepRecordsLocked discards records whose deadline + S_MAX is at or below
// D, raising R first. Run when admission needs room; a peer SHOULD discard
// only under pressure, so it is not run on a timer.
func (d *Dispatcher) sweepRecordsLocked(r *requestRecords) {
	c := d.clocks()
	guard := c.D()
	for author, m := range r.byAuthor {
		for key, deadline := range m {
			if guard < deadline+SMaxMs || !c.discardable(deadline) {
				continue
			}
			d.localState().DeleteState(recordsRoot + hex.EncodeToString(author.Bytes()) + "/" + key[1:])
			delete(m, key)
			r.total--
		}
		if len(m) == 0 {
			delete(r.byAuthor, author)
		}
	}
}

func (d *Dispatcher) clocks() *Clocks {
	d.clkOnce.Do(func() {
		if d.Clocks == nil {
			d.Clocks = NewClocks(d.localState())
		}
		capability.SetDiscardRecord(d.Clocks.R)
	})
	return d.Clocks
}

func (d *Dispatcher) localState() store.LocalState {
	d.lsOnce.Do(func() {
		if d.LocalState == nil {
			d.LocalState = store.NewMemoryLocalState()
		}
	})
	return d.LocalState
}

func (d *Dispatcher) freshnessBounds() FreshnessBounds {
	if d.Freshness != nil {
		return *d.Freshness
	}
	return DefaultFreshnessBounds
}

func (d *Dispatcher) authorHasPolicy(author hash.Hash) bool {
	return d.LocationIndex != nil && d.LocationIndex.Has("system/capability/policy/"+hex.EncodeToString(author.Bytes()))
}

// makeStaleResponse is 401 stale_request; its result carries the receiver's
// now or the bound that refused it (S-5 names the carriage, not the field —
// go's reading: `now` and `bound` on the error entity, in ms).
func (d *Dispatcher) makeStaleResponse(requestID, message string, now, bound uint64) (entity.Envelope, error) {
	errData := types.ErrorData{Code: "stale_request", Message: message, Now: now, Bound: bound}
	errEntity, err := errData.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	resultRaw, err := encodeToRaw(errEntity)
	if err != nil {
		return entity.Envelope{}, err
	}
	respEntity, err := types.ExecuteResponseData{RequestID: requestID, Status: 401, Result: resultRaw}.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	return entity.NewEnvelope(respEntity, nil), nil
}

// The clock seam (core post-0.8.3.25 rev 6 §7, `system/validate/clock`; rev 7
// R-3). These move this process's F and its monotonic clock, so they exist
// for a disposable conformance instance only: the seam handler is registered
// in conformance mode and nowhere else, and the harness ends the instance by
// restarting it from clean state.

// seamClock is the process-wide F offset the seam's `step` and `elapse` add
// to the wall clock. A peer with no seam never installs it.
type seamClock struct {
	mu     sync.Mutex
	offset int64
}

func (s *seamClock) now() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return uint64(time.Now().UnixMilli() + s.offset)
}

func (d *Dispatcher) seam() *seamClock {
	d.seamOnce.Do(func() {
		d.seamF = &seamClock{}
		capability.SetFreshnessClock(d.seamF.now)
	})
	return d.seamF
}

// SeamRead is `read`: F, R and D in milliseconds.
func (d *Dispatcher) SeamRead() (f, r, dd uint64) {
	d.seam()
	c := d.clocks()
	return c.F(), c.R(), c.D()
}

// SeamStep is `step {delta_ms}`: F moves by a signed amount and the monotonic
// clock does not — a clock step and a suspend alike, which a peer cannot tell
// apart.
func (d *Dispatcher) SeamStep(deltaMs int64) {
	s := d.seam()
	s.mu.Lock()
	s.offset += deltaMs
	s.mu.Unlock()
}

// SeamElapse is `elapse {ms}`: the monotonic clock and F advance together —
// time passing.
func (d *Dispatcher) SeamElapse(ms uint64) {
	s := d.seam()
	c := d.clocks()
	s.mu.Lock()
	s.offset += int64(ms)
	s.mu.Unlock()
	c.mu.Lock()
	c.monoExtra += time.Duration(ms) * time.Millisecond
	c.mu.Unlock()
}

// SeamDiscard is `discard`: one discard pass now, under the current D. It
// returns how many items were discarded and R after the pass. go discards
// request records; markers, withdrawals and floors are kept (keeping
// everything is safe under every reading, S-5 §5).
func (d *Dispatcher) SeamDiscard() (discarded int, r uint64) {
	d.seam()
	rec := d.records()
	rec.mu.Lock()
	rec.load(d.localState())
	before := rec.total
	d.sweepRecordsLocked(rec)
	discarded = before - rec.total
	rec.mu.Unlock()
	return discarded, d.clocks().R()
}
