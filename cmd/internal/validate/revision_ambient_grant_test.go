package validate

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/ext/revision"
)

// TestAnAmbientSendCarriesTheGrantItsTargetDelivered runs row 68's sender
// check against an in-process go peer with REVISION: the fetch its pull sends
// back over the validator's session carries the grant the validator delivered
// in authenticate, with its chain, and with no grant delivered nothing is sent.
//
// Mutation witnesses (run 2026-12-11, not in CI):
//   - grantedTo (core/peer/connection.go) returning true: go sends the token
//     it minted for the validator back as the fetch's capability, and the
//     control FAILs ("... carrying <hash>, the token the target minted for the
//     validator").
//   - that, and the S-4 install of the initiator's grant
//     (Connection.SetOriginatingCapability from connState.HeldGrant) removed:
//     the arm with a grant FAILs the same way.
func TestAnAmbientSendCarriesTheGrantItsTargetDelivered(t *testing.T) {
	_, client, ctx := sessionPeerWith(t, peer.WithHandler("system/revision", revision.NewHandler()))
	if client.sessionGrant.ContentHash.IsZero() {
		t.Fatal("the validator's session delivered no grant in authenticate (S-4)")
	}
	out := ambientSendCarriesTheDeliveredGrant(ctx, client)
	if out.Severity() != Pass {
		t.Fatalf("%s: %s", out.Severity(), out.message)
	}
	if testing.Verbose() {
		t.Log(out.message)
	}
}
