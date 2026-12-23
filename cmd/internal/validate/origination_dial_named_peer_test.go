package validate

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/ext/conformance"
)

// TestDialNamedPeerRowPassesAgainstGo runs the row against an in-process go
// target with the §7a seam. Mutation witness (run 2026-12-09, not in CI):
// with the dialed-peer comparison in protocol.VerifySessionHello removed, the
// target authenticates to C and sends it the EXECUTE meant for B, and this
// test is red ("C accepted 1 connection(s), read 2 frame(s)").
func TestDialNamedPeerRowPassesAgainstGo(t *testing.T) {
	_, client, ctx := sessionPeerWith(t,
		peer.WithHandler(conformance.PatternEcho, conformance.NewEchoHandler()),
		peer.WithHandler(conformance.PatternDispatchOutbound, conformance.NewDispatchOutboundHandler()))
	o := probeDialNamedPeer(ctx, client)
	if o.Severity() != Pass {
		t.Fatalf("%s: %s", o.Severity(), o.message)
	}
	t.Log(o.message)
}

// TestDialNamedPeerRowSkipsWithNoSeam: with no dispatch-outbound the target
// cannot be made to dial, and the row says so rather than passing.
func TestDialNamedPeerRowSkipsWithNoSeam(t *testing.T) {
	_, client, ctx := sessionPeerWith(t)
	if o := probeDialNamedPeer(ctx, client); o.Severity() != Skip {
		t.Fatalf("%s: %s; want SKIP", o.Severity(), o.message)
	}
}
