package validate

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/ext/conformance"
)

// TestServingDialerGrantDrivenThroughDispatchOutbound: at a peer with the
// conformance seam and no relay handler, the dial is driven through
// dispatch-outbound, so the row is decided — go sends its grant — where it
// was INCONCLUSIVE.
func TestServingDialerGrantDrivenThroughDispatchOutbound(t *testing.T) {
	_, client, ctx := sessionPeerWith(t,
		peer.WithHandler(conformance.PatternEcho, conformance.NewEchoHandler()),
		peer.WithHandler(conformance.PatternDispatchOutbound, conformance.NewDispatchOutboundHandler()))
	if o := probeServingDialerGrant(ctx, client); o.Severity() != Pass {
		t.Fatalf("%s: %s", o.Severity(), o.message)
	} else {
		t.Log(o.message)
	}
}

// TestServingDialerGrantWithNoSeamIsInconclusive is the control: with
// neither road, the row stays a WARN, never a pass.
func TestServingDialerGrantWithNoSeamIsInconclusive(t *testing.T) {
	_, client, ctx := sessionPeerWith(t)
	if o := probeServingDialerGrant(ctx, client); o.Severity() != Warn {
		t.Fatalf("%s: %s; want the INCONCLUSIVE WARN", o.Severity(), o.message)
	}
}
