package validate

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/ext/conformance"
)

// TestFailedSendRowPassesAgainstGo runs the row against an in-process go
// target with the §7a seam: B breaks the transport under the second echo,
// the target answers 503 connection_broken, and B reads no resend.
//
// Mutation witnesses (run 2026-12-10, not in CI):
//   - peer.remoteExecute retrying conn.Execute once on a transport error
//     (a fresh establishRemote, then the same send): B reads a second echo
//     for the broken send and this test is red ("was resent").
//   - transportFailure returning the bare error, untyped: dispatch-outbound
//     answers 502 reentry_dispatch_failed and this test is red ("§6.12
//     names the code").
func TestFailedSendRowPassesAgainstGo(t *testing.T) {
	_, client, ctx := sessionPeerWith(t,
		peer.WithHandler(conformance.PatternEcho, conformance.NewEchoHandler()),
		peer.WithHandler(conformance.PatternDispatchOutbound, conformance.NewDispatchOutboundHandler()))
	o := probeFailedSend(ctx, client)
	if o.Severity() != Pass {
		t.Fatalf("%s: %s", o.Severity(), o.message)
	}
	t.Log(o.message)
}

// TestFailedSendRowSkipsWithNoSeam: with no dispatch-outbound the target
// cannot be made to send, and the row says so rather than passing.
func TestFailedSendRowSkipsWithNoSeam(t *testing.T) {
	_, client, ctx := sessionPeerWith(t)
	if o := probeFailedSend(ctx, client); o.Severity() != Skip {
		t.Fatalf("%s: %s; want SKIP", o.Severity(), o.message)
	}
}
