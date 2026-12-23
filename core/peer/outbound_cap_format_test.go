package peer

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
)

// V7 §4.5a item 5: a cap chain does not cross a format boundary, and item 2
// forbids transmitting an entity outside the connection's active format. The
// dialer's two reused slots — the connection-scoped originating grant and the
// durable held_capability — are each skipped when the cap's own format is not
// the connection's, and the selection falls through to the cap this
// connection's authenticate returned.
//
// Both peers run the SHA-256 floor, so the connection is active at 0x00 and a
// 0x01 cap in either slot is the shape a SHA-384-negotiated earlier connection
// (or a home-minted cache) would leave behind.
func TestOutboundCapabilityNeverCrossesTheActiveFormat(t *testing.T) {
	alice := newMultiplexTestPeer(t, 0)
	bob := newMultiplexTestPeer(t, 0)

	conn := connectClient(t, alice, bob)
	defer conn.Close()
	if got := conn.activeFormat(); got != hash.AlgorithmSHA256 {
		t.Fatalf("test is vacuous: the connection negotiated 0x%02x, not the floor", got)
	}
	baseline, _, _ := conn.selectOutboundCapability()
	if baseline.ContentHash.Algorithm != hash.AlgorithmSHA256 {
		t.Fatalf("baseline selection is not at the active format: 0x%02x", baseline.ContentHash.Algorithm)
	}

	t.Run("originating slot", func(t *testing.T) {
		granter, err := crypto.Generate()
		if err != nil {
			t.Fatal(err)
		}
		granterIdentity, err := granter.IdentityEntity()
		if err != nil {
			t.Fatal(err)
		}
		cap256, supporting := mintOriginatingCap(t, granterIdentity.ContentHash, alice.identity.ContentHash)
		cap384, err := entity.NewEntityFormat(hash.AlgorithmSHA384, cap256.Type, cap256.Data)
		if err != nil {
			t.Fatal(err)
		}
		conn.SetOriginatingCapability(cap384, map[hash.Hash]entity.Entity{supporting.ContentHash: supporting})
		if got, _, _ := conn.selectOutboundCapability(); got.ContentHash == cap384.ContentHash {
			t.Fatalf("a 0x01 originating grant was selected on a 0x00 connection (§4.5a item 5)")
		}
		// Control: the same grant at the active format is still preferred.
		conn.SetOriginatingCapability(cap256, map[hash.Hash]entity.Entity{supporting.ContentHash: supporting})
		if got, _, _ := conn.selectOutboundCapability(); got.ContentHash != cap256.ContentHash {
			t.Fatalf("control: the active-format originating grant was not selected")
		}
	})

	t.Run("held slot", func(t *testing.T) {
		fresh := connectClient(t, alice, bob)
		defer fresh.Close()
		held := baseline
		held384, err := entity.NewEntityFormat(hash.AlgorithmSHA384, held.Type, held.Data)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := alice.Store().Put(held384); err != nil {
			t.Fatal(err)
		}
		remoteHash, err := protocol.ResolveRemoteIdentityHash(fresh.session.RemotePeerID, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := protocol.WriteHeldSession(alice.Store(), alice.LocationIndex(), string(alice.PeerID()),
			string(fresh.session.RemotePeerID), bob.keypair.PublicKey, remoteHash, held384, 1, 0); err != nil {
			t.Fatalf("write a 0x01 held session: %v", err)
		}
		if got, ok := protocol.ReadHeldCapability(alice.Store(), alice.LocationIndex(), string(alice.PeerID()), remoteHash); !ok || got.ContentHash != held384.ContentHash {
			t.Fatalf("test is vacuous: the durable slot does not hold the 0x01 cap")
		}
		got, _, _ := fresh.selectOutboundCapability()
		if got.ContentHash == held384.ContentHash {
			t.Fatalf("a 0x01 held_capability was selected on a 0x00 connection (§4.5a item 5)")
		}
		if got.ContentHash.Algorithm != hash.AlgorithmSHA256 {
			t.Fatalf("fallback is not at the active format: 0x%02x", got.ContentHash.Algorithm)
		}
	})
}
