package peer

import (
	"context"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/tree"
)

// establishReciprocalPair brings up a rendezvous-classified establishment and
// returns the acceptor-side connection with the §6.5 (b) grant installed.
func establishReciprocalPair(t *testing.T, ctx context.Context) (dialer, acceptor *Peer, inbound *Connection) {
	t.Helper()
	dialer = newMultiplexTestPeer(t, 0)
	acceptor = newMultiplexTestPeer(t, 0)

	conn, err := dialer.Connect(ctx, acceptor.Addr().String())
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.MarkEstablishedViaRendezvousKey()
	if err := conn.PerformConnect(ctx); err != nil {
		t.Fatalf("handshake: %v", err)
	}

	inbound = acceptorConnFor(t, acceptor, dialer)
	if !inbound.AwaitOriginatingCapability(ctx, ReciprocalGrantVectorFloor) {
		t.Fatal("reciprocal grant never landed")
	}
	return dialer, acceptor, inbound
}

// originateBack drives the acceptor→dialer reach that the reciprocal grant
// authorizes: a §4.4-floor `system/tree:get` the grant covers if it covers
// anything.
func originateBack(t *testing.T, ctx context.Context, dialer, acceptor *Peer) (uint, error) {
	t.Helper()
	params, resource, err := tree.CreateGetRequest("system/type/system/peer", "hash")
	if err != nil {
		t.Fatalf("build get request: %v", err)
	}
	uri := "entity://" + string(dialer.PeerID()) + "/system/tree"
	resp, err := acceptor.RemoteExecute(ctx, uri, "get", params, resource)
	if err != nil {
		return 0, err
	}
	return resp.Status, nil
}

// TestWieldingByReferenceIsRefused is SIGNALING step 2 (arch -20-e,
// G-20b-5): the wielder carries the capability, the granter's identity and the
// granter's signature, and the author no longer resolves them from its own
// side. The acceptor keeps the cap selected and carries none of its chain; the
// dialer that minted it MUST refuse.
//
// Before step 2 this exact vector answered 200, through the authored-grant set
// the dialer kept for every reciprocal grant it sent. If it ever passes again,
// naming a grant has started to stand in for carrying it.
func TestWieldingByReferenceIsRefused(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	dialer, acceptor, inbound := establishReciprocalPair(t, ctx)

	cap, supporting, ok := inbound.OriginatingCapability()
	if !ok {
		t.Fatal("grant reported ready but no capability installed")
	}
	if len(supporting) == 0 {
		t.Fatal("grant landed with no supporting entities — nothing to strip, so this vector would prove nothing")
	}

	inbound.SetOriginatingCapability(cap, nil)

	status, err := originateBack(t, ctx, dialer, acceptor)
	if err != nil {
		t.Fatalf("acceptor origination failed at the transport: %v", err)
	}
	if status != 403 {
		t.Fatalf("references-only origination status=%d, want 403 — the dialer resolved a grant the wielder did not carry", status)
	}
}

// TestInlinedChainStillVerifiesUnchanged is the other half of step 2: a
// wielder that carries the whole chain, which every seat does since step 1,
// is authorized exactly as before.
func TestInlinedChainStillVerifiesUnchanged(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	dialer, acceptor, _ := establishReciprocalPair(t, ctx)

	status, err := originateBack(t, ctx, dialer, acceptor)
	if err != nil {
		t.Fatalf("acceptor origination failed at the transport: %v", err)
	}
	if status != 200 {
		t.Fatalf("inlined-chain origination status=%d, want 200 — the pre-ruling shape regressed", status)
	}
}
