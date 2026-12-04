package peer

import (
	"context"
	"errors"
	"net"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
)

// TestDiscoveryDialDecidesOnTheReceivedPeerID pins core rev 6 #6 (K-17): a
// discovery dial decides on the peer_id the responder proved, after the proof
// and before this peer identifies itself. Refused → the session ends with no
// frame and no authenticate; accepted → authenticate follows.
func TestDiscoveryDialDecidesOnTheReceivedPeerID(t *testing.T) {
	server := startPeer(t, WithSession(true))
	client := startPeer(t, WithSession(true))
	dial := func(decide DiscoveryDecision) (crypto.PeerID, error) {
		raw, err := net.Dial("tcp", server.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conn := client.ConnectVia(raw)
		defer conn.Close()
		var seen crypto.PeerID
		conn.AllowDiscovery(func(pid crypto.PeerID) bool { seen = pid; return decide(pid) })
		return seen, conn.PerformConnect(context.Background())
	}

	var seen crypto.PeerID
	refuse := func(pid crypto.PeerID) bool { seen = pid; return false }
	if _, err := dial(refuse); !errors.Is(err, ErrDiscoveryRefused) {
		t.Fatalf("a refusing decision must end the dial with ErrDiscoveryRefused, got %v", err)
	}
	if seen != server.PeerID() {
		t.Errorf("the decision must be made on the responder's proved peer_id: got %q, want %q", seen, server.PeerID())
	}
	if _, err := dial(func(pid crypto.PeerID) bool { return pid == server.PeerID() }); err != nil {
		t.Fatalf("an accepting decision must complete the connect (authenticate follows): %v", err)
	}
	if _, err := dial(AcceptAnyPeer); err != nil {
		t.Fatalf("accept-all is permitted: %v", err)
	}
}
