package discovery

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// §3.0.1 / §3.1 — the watchable prefix is bounded. A LAN neighbour is
// unauthenticated and mDNS discovery is on by default, so every bound here
// is reachable from the network with no credential.

// fakeClock is a settable time source for Handler.now.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// livenessRig wires the substrate over the REAL PeerBinder and memory stores
// (the production binder, not the test double), with a fake clock.
func livenessRig(t *testing.T) (*Handler, *stubBackend, *fakeClock, store.ContentStore, store.LocationIndex) {
	t.Helper()
	cs := store.NewMemoryContentStore()
	li := store.NewMemoryLocationIndex()
	clk := &fakeClock{t: time.UnixMilli(1_730_000_000_000)}
	h := NewHandler()
	h.now = clk.now
	h.SetupStore(discoveryGrant(t, cs, li, h.Manifest().InternalScope))
	stub := newStubBackend("mdns", nil)
	h.RegisterBackend(stub)
	return h, stub, clk, cs, li
}

func mdnsHint(t *testing.T, host string, port int) cbor.RawMessage {
	t.Helper()
	// A struct, not a map: map key order is random under cbor.Marshal, and
	// two "identical" hints would then differ byte-wise.
	raw, err := cbor.Marshal(struct {
		HostName string `cbor:"host_name"`
		Port     int    `cbor:"port"`
	}{host, port})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func sighting(key string, ttl time.Duration, at time.Time, hint cbor.RawMessage) Observation {
	return Observation{Key: key, TTL: ttl, Candidate: types.CandidateData{
		Backend: "mdns", ObservedAt: uint64(at.UnixMilli()), EndpointHint: hint,
	}}
}

// G-A6: re-observing one service every 30 s used to bind a NEW path each
// time, because the path was the content hash and the hash includes
// observed_at. 100 re-observations measured 100 bindings and 100 stored
// entities before the fix.
func TestReobservingOneServiceBindsOneCandidate(t *testing.T) {
	h, stub, clk, cs, li := livenessRig(t)
	base := cs.Len() // the rig's own entities: identity, grant, signature
	const key = "peer-a:primary._entity-core._udp.local."
	hint := mdnsHint(t, "a.local.", 9000)

	const N = 100
	for i := 0; i < N; i++ {
		stub.pushObserve(sighting(key, 120*time.Second, clk.now(), hint))
		clk.advance(30 * time.Second)
	}
	if got := li.LenPrefix(types.CandidatePrefix("mdns")); got != 1 {
		t.Fatalf("after %d re-observations of one service: %d bindings, want 1", N, got)
	}
	if got := cs.Len() - base; got != 1 {
		t.Fatalf("after %d unchanged re-observations: %d stored entities, want 1 (a last_seen refresh writes nothing)", N, got)
	}
	if got := h.LiveCandidates("mdns"); got != 1 {
		t.Fatalf("live index: %d, want 1", got)
	}

	// A real change (the service moved port) REPLACES the binding at the
	// same path — it does not add one.
	path := types.CandidateKeyStoragePath("mdns", key)
	before, _ := li.Get(path)
	stub.pushObserve(sighting(key, 120*time.Second, clk.now(), mdnsHint(t, "a.local.", 9001)))
	after, ok := li.Get(path)
	if !ok || after == before {
		t.Fatalf("changed endpoint must replace the binding at %s (before=%v after=%v ok=%v)", path, before, after, ok)
	}
	if got := li.LenPrefix(types.CandidatePrefix("mdns")); got != 1 {
		t.Fatalf("after an endpoint change: %d bindings, want 1", got)
	}
}

// §3.0.1 rule 2: reaped when now - last_seen > grace_window, grace_window =
// 2 × last_TTL. Driven with no further observation — a departed peer sends
// nothing.
func TestAgeReaperRemovesAfterGraceWindow(t *testing.T) {
	h, stub, clk, cs, li := livenessRig(t)
	base := cs.Len() // the rig's own entities: identity, grant, signature
	const key = "peer-b:primary._entity-core._udp.local."
	prefix := types.CandidatePrefix("mdns")
	stub.pushObserve(sighting(key, 60*time.Second, clk.now(), mdnsHint(t, "b.local.", 9000)))

	clk.advance(120 * time.Second) // exactly 2 × TTL: not yet past it
	if n := h.ReapExpired(); n != 0 || li.LenPrefix(prefix) != 1 {
		t.Fatalf("at grace boundary: reaped %d, bindings %d; want 0, 1", n, li.LenPrefix(prefix))
	}
	// A re-observation refreshes last_seen (rule 3) and restarts the window.
	stub.pushObserve(sighting(key, 60*time.Second, clk.now(), mdnsHint(t, "b.local.", 9000)))
	clk.advance(119 * time.Second)
	if n := h.ReapExpired(); n != 0 {
		t.Fatalf("refreshed candidate reaped early (%d)", n)
	}
	clk.advance(2 * time.Second)
	if n := h.ReapExpired(); n != 1 {
		t.Fatalf("past grace: reaped %d, want 1", n)
	}
	if got := li.LenPrefix(prefix); got != 0 {
		t.Fatalf("after reap: %d bindings, want 0", got)
	}
	if h.LiveCandidates("mdns") != 0 {
		t.Fatal("live index not cleared on reap")
	}
	if cs.Len()-base != 1 {
		t.Fatal("§7: the stored entity is retained after reap")
	}
}

// The reaper runs on its own: rule 2 must fire with no :scan and no
// observation.
func TestStartReaperSweepsWithoutObservation(t *testing.T) {
	h, stub, clk, _, li := livenessRig(t)
	stub.pushObserve(sighting("peer-c._entity-core._udp.local.", time.Second, clk.now(), mdnsHint(t, "c.local.", 1)))
	clk.advance(time.Hour)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.StartReaper(ctx, time.Millisecond)
	deadline := time.Now().Add(2 * time.Second)
	for li.LenPrefix(types.CandidatePrefix("mdns")) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("StartReaper did not reap an expired candidate")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestGraceWindowChoice(t *testing.T) {
	cases := []struct {
		name          string
		override, ttl time.Duration
		want          time.Duration
	}{
		{"spec default: 2 × TTL", 0, 120 * time.Second, 240 * time.Second},
		{"no TTL reported", 0, 0, DefaultGraceWindow},
		{"hostile TTL is bounded", 0, (1<<32 - 1) * time.Second, MaxGraceWindow},
		{"RFC 6762 §10 75-minute TTL honoured as written", 0, 4500 * time.Second, MaxGraceWindow},
		{"operator override wins", 10 * time.Second, 4500 * time.Second, 10 * time.Second},
	}
	for _, c := range cases {
		if got := graceFor(c.override, c.ttl); got != c.want {
			t.Errorf("%s: graceFor(%v, %v) = %v, want %v", c.name, c.override, c.ttl, got, c.want)
		}
	}
}

// §3.1: "the per-scan-count ceiling extends to the watchable session as a
// per-session-candidate ceiling. When the watchable session is at ceiling,
// new candidates are NOT written". A neighbour can advertise any number of
// distinct service instance names.
func TestSessionCeilingRefusesNewCandidates(t *testing.T) {
	h, stub, clk, _, li := livenessRig(t)
	h.SetScanCeiling(3)
	prefix := types.CandidatePrefix("mdns")
	hint := mdnsHint(t, "flood.local.", 1)
	for i := 0; i < 10; i++ {
		stub.pushObserve(sighting(fmt.Sprintf("flood-%d._entity-core._udp.local.", i), time.Second, clk.now(), hint))
	}
	if got := li.LenPrefix(prefix); got != 3 {
		t.Fatalf("at ceiling 3 after 10 distinct services: %d bindings", got)
	}
	if got := h.DroppedAtCeiling("mdns"); got != 7 {
		t.Fatalf("dropped: %d, want 7", got)
	}
	// A candidate already live is still refreshed at the ceiling.
	stub.pushObserve(sighting("flood-0._entity-core._udp.local.", time.Second, clk.now(), hint))
	if got := h.DroppedAtCeiling("mdns"); got != 7 {
		t.Fatalf("a re-observation of a live candidate was dropped (dropped=%d)", got)
	}
	// Once they age out, room is made for new candidates.
	clk.advance(time.Minute)
	h.ReapExpired()
	stub.pushObserve(sighting("late._entity-core._udp.local.", time.Second, clk.now(), hint))
	if got := li.LenPrefix(prefix); got != 1 {
		t.Fatalf("after reap + one new service: %d bindings, want 1", got)
	}
}

// §3.1 via :scan — a new candidate refused at the session ceiling is not in
// the snapshot (nothing binds its hash), and that is surfaced, not silent.
func TestScanAtSessionCeilingSurfacesTruncation(t *testing.T) {
	h, stub, clk, _, _ := livenessRig(t)
	h.SetScanCeiling(2)
	hint := mdnsHint(t, "x.local.", 1)
	stub.pushObserve(sighting("a._entity-core._udp.local.", time.Minute, clk.now(), hint))
	stub.pushObserve(sighting("b._entity-core._udp.local.", time.Minute, clk.now(), hint))
	stub.candidates = []types.CandidateData{{Backend: "mdns", ObservedAt: 7, EndpointHint: hint}}

	resp, err := h.Handle(context.Background(), makeScanReq(t, "mdns"))
	if err != nil || resp.Status != 200 {
		t.Fatalf("scan: err=%v status=%d", err, resp.Status)
	}
	res, _ := types.ScanResultDataFromEntity(resp.Result)
	if len(res.Candidates) != 0 || !res.Truncated || res.Code == nil || *res.Code != types.DiscoveryErrScanOverflow {
		t.Fatalf("want empty truncated snapshot with %q, got %+v", types.DiscoveryErrScanOverflow, res)
	}
}

// §3.0.1 rule 4: an observation with no stable identity (one-shot backends)
// has no TTL semantic and is never age-reaped.
func TestKeylessObservationIsNeverAgeReaped(t *testing.T) {
	h, stub, clk, _, li := livenessRig(t)
	stub.pushObserve(Observation{Candidate: types.CandidateData{Backend: "mdns", ObservedAt: 1}})
	clk.advance(1000 * time.Hour)
	if n := h.ReapExpired(); n != 0 || li.LenPrefix(types.CandidatePrefix("mdns")) != 1 {
		t.Fatalf("keyless candidate age-reaped (reaped=%d)", n)
	}
}

// §3.0.1 rule 5: a carrier-native departure signal means no local grace
// window. The candidate keeps its stable key (refresh in place, rule 3), is
// never age-reaped however long it goes unseen and whatever TTL it carried,
// and is removed the moment the backend reports it gone.
func TestCarrierNativeDepartureHasNoLocalGrace(t *testing.T) {
	h, stub, clk, _, li := livenessRig(t)
	const key = "peer-r:rendezvous"
	prefix := types.CandidatePrefix("mdns")
	obs := sighting(key, 60*time.Second, clk.now(), mdnsHint(t, "r.example.", 443))
	obs.CarrierNativeDeparture = true
	stub.pushObserve(obs)
	if got := li.LenPrefix(prefix); got != 1 {
		t.Fatalf("bound %d, want 1", got)
	}
	clk.advance(1000 * time.Hour)
	if n := h.ReapExpired(); n != 0 || li.LenPrefix(prefix) != 1 {
		t.Fatalf("a carrier-native candidate was age-reaped by a local grace window (reaped=%d)", n)
	}
	stub.pushReap(key)
	if got := li.LenPrefix(prefix); got != 0 {
		t.Fatalf("after the carrier's departure signal: %d bindings, want 0", got)
	}
}
