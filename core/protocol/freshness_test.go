package protocol

import (
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

func respCode(t *testing.T, env *entity.Envelope) (uint, types.ErrorData) {
	t.Helper()
	rd, err := types.ExecuteResponseDataFromEntity(env.Root)
	if err != nil {
		t.Fatal(err)
	}
	var e entity.Entity
	if err := decodeEntity(rd.Result, &e); err != nil {
		t.Fatal(err)
	}
	ed, err := types.ErrorDataFromEntity(e)
	if err != nil {
		t.Fatal(err)
	}
	return rd.Status, ed
}

func freshDispatcher(t *testing.T) *Dispatcher {
	kp, _ := crypto.Generate()
	return &Dispatcher{Store: store.NewMemoryContentStore(), LocationIndex: store.NewMemoryLocationIndex(), LocalPeerID: kp.PeerID()}
}

// TestFreshness_S5Rev5 pins S-5's freshness step: the deadline is a function
// of the signed bytes; a lifetime past the bound is REFUSED carrying the
// bound, never clamped (Q-1); a request outside the predicate is refused
// carrying now.
func TestFreshness_S5Rev5(t *testing.T) {
	d := freshDispatcher(t)
	now := uint64(time.Now().UnixMilli())
	restore := capability.SetFreshnessClock(func() uint64 { return now })
	defer restore()

	if _, dl, ok := d.freshnessCheck(types.ExecuteData{IssuedAt: now}); !ok || dl != now+WDefaultMs {
		t.Fatalf("no expires_at: deadline %d ok=%v, want issued_at + W_DEFAULT", dl, ok)
	}
	long := now + 3_600_000
	resp, _, ok := d.freshnessCheck(types.ExecuteData{IssuedAt: now, ExpiresAt: &long})
	if ok {
		t.Fatal("an unknown author's hour-long request must be refused, not clamped (W = 300 s)")
	}
	if st, ed := respCode(t, resp); st != 401 || ed.Code != "stale_request" || ed.Bound != DefaultFreshnessBounds.W {
		t.Fatalf("got %d/%s bound=%d, want 401 stale_request carrying W", st, ed.Code, ed.Bound)
	}
	resp, _, ok = d.freshnessCheck(types.ExecuteData{IssuedAt: now + 31_000})
	if ok {
		t.Fatal("issued 31 s ahead (S = 30 s) must be not yet valid")
	}
	if st, ed := respCode(t, resp); st != 401 || ed.Now != now {
		t.Fatalf("got %d now=%d, want 401 carrying now", st, ed.Now)
	}
	if _, _, ok := d.freshnessCheck(types.ExecuteData{IssuedAt: now - WDefaultMs - 30_000}); ok {
		t.Fatal("at deadline + S the request is expired")
	}
	if _, _, ok := d.freshnessCheck(types.ExecuteData{IssuedAt: now - WDefaultMs - 29_999}); !ok {
		t.Fatal("one ms inside deadline + S the request is valid")
	}
}

// TestRecords_S5 pins the repeat and capacity steps: a recorded request is
// 409; past the per-author bound 429; past the total, an author with no
// policy entry 503; records survive a restart (they are durable).
func TestRecords_S5(t *testing.T) {
	d := freshDispatcher(t)
	d.Freshness = &FreshnessBounds{W: 300_000, WMax: 600_000, S: 30_000, PerAuthor: 2, Total: 3}
	a := hash.Hash{Digest: [64]byte{1}}
	b := hash.Hash{Digest: [64]byte{2}}
	far := uint64(time.Now().UnixMilli()) + 300_000
	admit := func(d *Dispatcher, author hash.Hash, id string) (uint, bool) {
		resp, ok := d.admitRecord(types.ExecuteData{Author: author, RequestID: id}, far)
		if ok {
			return 0, true
		}
		st, _ := respCode(t, resp)
		return st, false
	}
	if _, ok := admit(d, a, "r1"); !ok {
		t.Fatal("first admission")
	}
	if st, ok := admit(d, a, "r1"); ok || st != 409 {
		t.Fatalf("repeat → %d, want 409", st)
	}
	admit(d, a, "r2")
	if st, ok := admit(d, a, "r3"); ok || st != 429 {
		t.Fatalf("past the per-author bound → %d, want 429", st)
	}
	admit(d, b, "s1")
	if st, ok := admit(d, b, "s2"); ok || st != 503 {
		t.Fatalf("past the total for an author with no policy → %d, want 503", st)
	}
	restarted := &Dispatcher{Store: d.Store, LocationIndex: d.LocationIndex, LocalState: d.localState(), LocalPeerID: d.LocalPeerID, Freshness: d.Freshness}
	if st, ok := admit(restarted, a, "r1"); ok || st != 409 {
		t.Fatalf("after a restart the repeat → %d, want 409 (records are durable)", st)
	}
}

// TestClocks_S5Rev5 pins F/R/D: D does not move at start, never passes F, and
// advances at most ρ × elapsed; a discard raises R durably first; R survives a
// restart and never decreases; expiry reads max(F, R); D may be lowered only
// to R.
func TestClocks_S5Rev5(t *testing.T) {
	ls := store.NewMemoryLocalState()
	f := buildTimeMs + 1_000_000
	c := NewClocks(ls)
	c.now = func() uint64 { return f }
	if c.D() != buildTimeMs {
		// at start D sits at its stored value; ρ × (a few µs) is ~0
		if c.D() > buildTimeMs+10 {
			t.Fatalf("D moved at start: %d", c.D())
		}
	}
	c.m0 = time.Now().Add(-time.Hour) // an hour of process time: ρ·t far past F
	if got := c.D(); got != f {
		t.Fatalf("D = %d, want it capped at F = %d", got, f)
	}
	end := f - SMaxMs - 1
	if !c.discardable(end) || c.R() != end+SMaxMs {
		t.Fatalf("a discard at D ≥ end + S_MAX must raise R to end + S_MAX; R = %d", c.R())
	}
	if c.discardable(f) {
		t.Fatal("nothing ending after D − S_MAX is discardable")
	}
	r := c.R()
	c2 := NewClocks(ls)
	if c2.R() != r {
		t.Fatalf("R after a restart = %d, want %d (durable)", c2.R(), r)
	}
	restore := capability.SetDiscardRecord(c2.R)
	defer restore()
	e := end
	if capability.ValidityAt(end-1_000_000, &e, end-200_000, 30_000) != capability.PastEnd {
		t.Fatal("with the clock set back, a discarded item must still be expired on R")
	}
	if c2.LowerD(r-1) == nil {
		t.Fatal("D may not be lowered below R")
	}
	if c2.LowerD(r) != nil {
		t.Fatal("D may be lowered to R")
	}
}
