package validate

import (
	"sync/atomic"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
)

// TestC9TokenNeverOutlivesItsLiveEntry runs c9_dead_entry_keeps_ttl_not_expiry
// against a peer built from this tree, under a freshness clock that runs
// 3 ms ahead on every read. S-15 caps a handshake token at its live entry's
// expires_at by turning it into what is left now; the token then expires at
// the mint's now + that. When the lifetime was read before the mint's now
// (and on the wall clock, not the mint's), any time between the two let the
// token outlive its entry: the gate saw it fail in two passes of four once
// core -N put a chain resolution between them. This clock makes every such
// gap visible, every run.
func TestC9TokenNeverOutlivesItsLiveEntry(t *testing.T) {
	var reads atomic.Uint64
	restore := capability.SetFreshnessClock(func() uint64 {
		return uint64(time.Now().UnixMilli()) + 3*reads.Add(1)
	})
	t.Cleanup(restore)
	_, client, ctx := sessionPeerWith(t)
	r := NewCheckRunner(catSecurity)
	runRev14S15Rows(ctx, r, client)
	for _, c := range r.Results() {
		if c.Name == "c9_dead_entry_keeps_ttl_not_expiry" {
			if c.Severity != Pass {
				t.Fatalf("%s: %s", c.Severity, c.Message)
			}
			return
		}
	}
	t.Fatal("c9_dead_entry_keeps_ttl_not_expiry did not run")
}
