package validate

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/ext/conformance"
)

// TestCallerAcceptanceAgainstThisTree: go's outbound caller verifies every
// response by its signature and `request` (protocol.VerifyResponse), so each
// forgery is discarded and the honest echo relayed.
func TestCallerAcceptanceAgainstThisTree(t *testing.T) {
	_, client, ctx := sessionPeerWith(t,
		peer.WithHandler(conformance.PatternEcho, conformance.NewEchoHandler()),
		peer.WithHandler(conformance.PatternDispatchOutbound, conformance.NewDispatchOutboundHandler()))
	r := NewCheckRunner(catSecurity)
	runCallerAcceptanceRow(ctx, r, client)
	for _, c := range r.Results() {
		if c.Severity != Pass {
			t.Errorf("%s: %s: %s", c.Name, c.Severity, c.Message)
		} else {
			t.Log(c.Message)
		}
	}
}
