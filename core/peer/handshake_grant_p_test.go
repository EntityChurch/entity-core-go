package peer

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestP_TheDialersGrantIsTheSlotsOneLiveToken is core -P at the dialing half
// (S-4's session grant, and the §6.5 reciprocal grant): a peer that dials out
// delivers a grant too, so it holds at most one live token for the remote
// across both halves. An unchanged assembly re-sends the slot's token; a
// changed one mints fresh and revokes what it replaced; and the dialed half
// then hands back the dialer's token rather than minting a second.
//
// Until -P every dial minted a new token that no slot named: CAP-4's
// withdrawal could find none of them, and each stayed live — with no ttl_ms,
// forever.
func TestP_TheDialersGrantIsTheSlotsOneLiveToken(t *testing.T) {
	p := startPeer(t, WithSession(true))
	remoteKP, _ := crypto.Generate()
	remoteID, _ := remoteKP.IdentityEntity()
	rid := remoteID.ContentHash
	revoked := func(h hash.Hash) bool {
		return p.LocationIndex().Has(capability.RevocationPathFor(h))
	}
	wide := append(protocol.DefaultConnectionGrants(), types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"app/*"}},
		Operations: types.CapabilityScope{Include: []string{"get", "put"}},
	})
	format := hash.AlgorithmSHA256

	_, t1, err := p.handshakeGrantFor(remoteKP.PeerID(), rid, wide, nil, format)
	if err != nil {
		t.Fatal(err)
	}
	_, again, err := p.handshakeGrantFor(remoteKP.PeerID(), rid, wide, nil, format)
	if err != nil {
		t.Fatal(err)
	}
	if again.ContentHash != t1.ContentHash {
		t.Error("an unchanged assembly must re-send the slot's token, not mint a second live one")
	}

	narrow := protocol.DefaultConnectionGrants()
	_, t2, err := p.handshakeGrantFor(remoteKP.PeerID(), rid, narrow, nil, format)
	if err != nil {
		t.Fatal(err)
	}
	if t2.ContentHash == t1.ContentHash {
		t.Fatal("setup: a narrowed assembly mints fresh")
	}
	if !revoked(t1.ContentHash) {
		t.Error("the dialer's replaced token is live: a withdrawal revoking the slot's token leaves the wider one (-P §4.2)")
	}
	if revoked(t2.ContentHash) {
		t.Error("control: the replacing token must be live")
	}
	if !capability.HoldsIssuanceRecord(p.LocationIndex(), t2.ContentHash) {
		t.Error("a fresh dialer grant must be recorded before it leaves (-K K3)")
	}

	// The dialed half reads the same slot: with the same assembly it hands back
	// t2, so the two halves never hold two live tokens for one remote.
	id, _ := p.keypair.IdentityEntity()
	got, _, prev, ok := protocol.ReusableHandshakeToken(p.Store(), p.LocationIndex(), p.PeerID(), id, rid, narrow, nil, format, capability.FreshnessNow())
	if prev.ContentHash != t2.ContentHash {
		t.Fatalf("the slot names %s; the dialer's grant was %s", prev.ContentHash, t2.ContentHash)
	}
	if !ok || got.ContentHash != t2.ContentHash {
		t.Error("the dialed half must reuse the dialer's live token from the shared slot")
	}
}
