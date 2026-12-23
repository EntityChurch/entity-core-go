package validate

import (
	"context"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/wire"
)

// preadmissionCoreRows runs the two core preadmission rows against an
// in-process session peer built from this tree.
func preadmissionCoreRows(t *testing.T, extra ...peer.Option) map[string]CheckResult {
	t.Helper()
	sessionDefaultsForTest(t)
	p := startOrderPeer(t, append([]peer.Option{peer.WithSession(true)}, extra...)...)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)
	addr := p.Addr().String()
	r := NewCheckRunner(catSessionLayer)
	declarePreadmissionCoreRows(r)
	runPreadmissionCoreRows(ctx, r, func() (*PeerClient, error) { return NewPeerClient(addr) }, wire.MaxFrameSize)
	out := map[string]CheckResult{}
	for _, c := range r.Results() {
		out[c.Name] = c
	}
	return out
}

// TestPreadmissionCoreRowsPassAgainstThisTree: go's peer refuses a third-typed
// root and an initiator's hello on an established session 400
// invalid_request, and with a request in flight answers (a1), (b) and (c)
// with their codes and keeps serving.
func TestPreadmissionCoreRowsPassAgainstThisTree(t *testing.T) {
	for name, c := range preadmissionCoreRows(t) {
		if c.Severity != Pass {
			t.Errorf("%s: %s: %s", name, c.Severity, c.Message)
		}
	}
}

// TestPreadmissionRefusalRowsPassAgainstThisTree: the full-profile rows,
// whose helpers the core rows now share, still pass against this tree.
func TestPreadmissionRefusalRowsPassAgainstThisTree(t *testing.T) {
	sessionDefaultsForTest(t)
	p := startOrderPeer(t, peer.WithSession(true))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	addr := p.Addr().String()
	for _, c := range runPreadmissionRefusal(ctx, func() (*PeerClient, error) { return NewPeerClient(addr) }) {
		if c.Severity != Pass {
			t.Errorf("%s: %s: %s", c.Name, c.Severity, c.Message)
		}
	}
}
