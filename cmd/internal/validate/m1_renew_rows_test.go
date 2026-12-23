package validate

import (
	"context"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/capability"
	"go.entitychurch.org/entity-core-go/ext/conformance"
	"go.entitychurch.org/entity-core-go/ext/handlers"
)

// emptyFloorPeer is a session peer built from this tree whose floor gives
// every identity but the validator's nothing (a non-nil empty assembly from
// its grant resolver), so a harness identity reaches RENEW-EMPTY-1's state;
// the validator keeps open access, which the row's setup needs.
func emptyFloorPeer(t *testing.T) (*PeerClient, context.Context) {
	t.Helper()
	sessionDefaultsForTest(t)
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	validator := kp.PeerID()
	capH := capability.NewHandler()
	hH := handlers.NewHandler()
	p := startOrderPeer(t, peer.WithSession(true), peer.WithHandler("system/capability", capH), peer.WithHandler("system/handler", hH),
		peer.WithHandler(conformance.PatternEcho, conformance.NewEchoHandler()),
		peer.WithHandler(conformance.PatternDispatchOutbound, conformance.NewDispatchOutboundHandler()),
		peer.WithGrantResolver(func(pid crypto.PeerID, _ hash.Hash) []types.GrantEntry {
			if pid == validator {
				return nil // the configured floor: open access
			}
			return []types.GrantEntry{}
		}))
	capH.SetupAuthority(p.Keypair(), p.Identity())
	hH.SetupAuthority(p.Keypair(), p.Identity())
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)
	client, err := NewPeerClientWithKeypair(p.Addr().String(), kp)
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
	return client, ctx
}

// TestRenewDialer1AgainstThisTree drives RENEW-DIALER-1 (-M Am. 1 §9.4) at a
// peer built from this tree: the dial goes through dispatch-outbound, the
// harness renews down the session the target opened, and the control reaches
// go's per-source bound (200/s), keyed by the session's peer.
func TestRenewDialer1AgainstThisTree(t *testing.T) {
	_, client, ctx := sessionPeerWith(t,
		peer.WithHandler(conformance.PatternEcho, conformance.NewEchoHandler()),
		peer.WithHandler(conformance.PatternDispatchOutbound, conformance.NewDispatchOutboundHandler()))
	o := probeRenewDialer1(ctx, client)
	if o.Severity() != Pass {
		t.Fatalf("%s: %s", o.Severity(), o.message)
	}
	t.Log(o.message)
}

// TestRenewEmpty1AgainstThisTree drives RENEW-EMPTY-1 at two peers built
// from this tree: one whose floor is empty (the row applies, and must PASS),
// and the default floor (not applicable, a SKIP naming why, with its control
// held).
func TestRenewEmpty1AgainstThisTree(t *testing.T) {
	t.Run("an empty floor", func(t *testing.T) {
		client, ctx := emptyFloorPeer(t)
		o := probeRenewEmpty1(ctx, client)
		if o.Severity() != Pass {
			t.Fatalf("%s: %s", o.Severity(), o.message)
		}
		t.Log(o.message)
	})
	t.Run("the default floor", func(t *testing.T) {
		_, client, ctx := sessionPeerWith(t,
			peer.WithHandler(conformance.PatternEcho, conformance.NewEchoHandler()),
			peer.WithHandler(conformance.PatternDispatchOutbound, conformance.NewDispatchOutboundHandler()))
		o := probeRenewEmpty1(ctx, client)
		if o.Severity() != Skip {
			t.Fatalf("%s: %s; want the not-applicable SKIP", o.Severity(), o.message)
		}
		t.Log(o.message)
	})
}
