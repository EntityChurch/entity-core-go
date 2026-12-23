package peer

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestF1_TheDialersReplacedGrantStaysLive is core -F F-4 at go's dialing
// half (S-4's session grant, and the §6.5 reciprocal grant): an unchanged
// assembly re-sends the slot's token; a changed one mints fresh and leaves
// the earlier one live, recorded, and named for a withdrawal; and the dialed
// half then hands back the dialer's latest token from the shared slot.
func TestF1_TheDialersReplacedGrantStaysLive(t *testing.T) {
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

	_, t1, err := p.handshakeGrantFor(remoteKP.PeerID(), rid, wide, nil, nil, format)
	if err != nil {
		t.Fatal(err)
	}
	_, again, err := p.handshakeGrantFor(remoteKP.PeerID(), rid, wide, nil, nil, format)
	if err != nil {
		t.Fatal(err)
	}
	if again.ContentHash != t1.ContentHash {
		t.Error("an unchanged assembly must re-send the slot's token")
	}

	narrow := protocol.DefaultConnectionGrants()
	_, t2, err := p.handshakeGrantFor(remoteKP.PeerID(), rid, narrow, nil, nil, format)
	if err != nil {
		t.Fatal(err)
	}
	if t2.ContentHash == t1.ContentHash {
		t.Fatal("setup: a narrowed assembly mints fresh")
	}
	for _, tok := range []struct {
		name string
		h    hash.Hash
	}{{"the earlier dialer grant", t1.ContentHash}, {"the fresh dialer grant", t2.ContentHash}} {
		if revoked(tok.h) {
			t.Errorf("%s is revoked: a mint revokes nothing (core -F F1)", tok.name)
		}
		if !capability.HoldsIssuanceRecord(p.LocationIndex(), tok.h) {
			t.Errorf("%s has no issuance record (-K K3; -F F1 drops none)", tok.name)
		}
	}
	roots, err := p.IssuedRootsFor(rid)
	if err != nil {
		t.Fatal(err)
	}
	named := map[hash.Hash]bool{}
	for _, h := range roots {
		named[h] = true
	}
	if !named[t1.ContentHash] || !named[t2.ContentHash] || len(roots) != 2 {
		t.Errorf("IssuedRootsFor names %v; want both dialer grants (core -F F3)", roots)
	}

	// The dialed half reads the same slot: with the same assembly it hands back
	// t2 rather than minting a third.
	id, _ := p.keypair.IdentityEntity()
	got, _, ok := protocol.ReusableHandshakeToken(p.Store(), p.LocationIndex(), p.PeerID(), id, rid, narrow, nil, nil, format, capability.FreshnessNow())
	if !ok || got.ContentHash != t2.ContentHash {
		t.Error("the dialed half must reuse the dialer's latest token from the shared slot")
	}
}
