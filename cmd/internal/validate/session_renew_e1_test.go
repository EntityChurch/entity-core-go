package validate

import (
	"context"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/capability"
)

// sessionDefaultsForTest runs the client in session mode for one test and
// puts the package's globals back after it.
func sessionDefaultsForTest(t *testing.T) {
	t.Helper()
	mode, defaults := SessionMode, types.ExecuteDefaults
	EnableSessionDefaults()
	t.Cleanup(func() { SessionMode, types.ExecuteDefaults = mode, defaults })
}

// TestPost084RowsPassAgainstThisTree drives the rows this round added or
// re-signed — E1's renew rows, the shared client's renew, the carried party
// (which no longer renews to learn its grant), -A R4, -E E6 and R7's
// mid-link row — against an in-process open-access peer built from this
// tree, and requires every one to PASS. A row that cannot pass against the
// kernel it was written beside is a harness defect, not a finding.
func TestPost084RowsPassAgainstThisTree(t *testing.T) {
	sessionDefaultsForTest(t)
	capH := capability.NewHandler()
	p := startOrderPeer(t, peer.WithSession(true), peer.WithHandler("system/capability", capH))
	capH.SetupAuthority(p.Keypair(), p.Identity())
	addr := p.Addr().String()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	client, err := NewPeerClient(addr)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	for _, c := range client.PerformHandshake(ctx) {
		if c.Severity == Fail {
			t.Fatalf("handshake: %s: %s", c.Name, c.Message)
		}
	}

	// The shared client's renew, twice: each names the token the one before
	// delivered.
	for i := 0; i < 2; i++ {
		before := client.deliveredToken
		if err := client.Renew(ctx); err != nil {
			t.Fatalf("PeerClient.Renew #%d: %v", i+1, err)
		}
		if client.deliveredToken == before || client.CapEntity().ContentHash != client.deliveredToken {
			t.Fatalf("PeerClient.Renew #%d did not adopt a fresh token", i+1)
		}
	}
	if _, _, err := client.TreeGet(ctx, securityAdmitPath); err != nil {
		t.Fatalf("the renewed token does not read %s: %v", securityAdmitPath, err)
	}

	a, err := newCarriedParty(addr)
	if err != nil {
		t.Fatalf("carried party: %v", err)
	}
	if a.token.ContentHash != a.rs.delivered {
		t.Error("the carried party's token is not the one its authenticate delivered")
	}
	a.rs.close()

	r := NewCheckRunner(catSessionLayer)
	declareSessionRenewE1(r)
	runSessionRenewE1(r, addr, client)
	s := NewCheckRunner(catSecurity)
	s.Declare("chain_mid_link_expiry_denied", "test")
	s.Run("chain_mid_link_expiry_denied", func() CheckOutcome { return toOutcome(probeChainMidLinkExpiryDenied(client)) })
	runPost084AERows(s, client, securityAdmitArmed(client))
	for _, c := range append(r.Results(), s.Results()...) {
		if c.Severity != Pass {
			t.Errorf("%s.%s: %s: %s", c.Category, c.Name, c.Severity, c.Message)
		}
	}
}
