package capability

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// senderChain builds a credential minter minted for leaf: a single-signature
// root, minter → delegate, carrying a max_delegation_ttl of ttl, and one link,
// delegate → leaf, dated createdAt and expiring at expiresAt.
func senderChain(t *testing.T, minter, delegate, leaf signer, ttl, createdAt, expiresAt uint64) (entity.Entity, map[hash.Hash]entity.Entity) {
	t.Helper()
	tree := "/" + string(minter.kp.PeerID()) + "/system/tree/*"
	grants := []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{tree}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
	}}
	rootExpiry := FreshnessNow() + 24*3_600_000
	root, err := types.CapabilityTokenData{
		Grants:            grants,
		Granter:           types.SingleSigGranter(minter.identity.ContentHash),
		Grantee:           delegate.identity.ContentHash,
		CreatedAt:         FreshnessNow(),
		ExpiresAt:         &rootExpiry,
		DelegationCaveats: &types.DelegationCaveats{MaxDelegationTTL: &ttl},
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	child, err := types.CapabilityTokenData{
		Grants:    grants,
		Granter:   types.SingleSigGranter(delegate.identity.ContentHash),
		Grantee:   leaf.identity.ContentHash,
		Parent:    &root.ContentHash,
		CreatedAt: createdAt,
		ExpiresAt: &expiresAt,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	included := map[hash.Hash]entity.Entity{root.ContentHash: root, child.ContentHash: child}
	for _, s := range []signer{minter, delegate, leaf} {
		included[s.identity.ContentHash] = s.identity
	}
	signSingle(t, root.ContentHash, minter, included)
	signSingle(t, child.ContentHash, delegate, included)
	return child, included
}

// TestSenderMeasuresDelegationTTLFromTheLinkItself pins post-0.8.3.37 -A A1,
// A2 (row A-b and control A-d, as unit rows). A link dated later than the
// sender's now + S, whose own expires_at − created_at is inside the parent's
// max_delegation_ttl, is sent: the clamp reads the sender's clock, and the
// target applies it on arrival. The target's own verdict on the same chain
// still clamps and refuses. A link whose bytes exceed the TTL is refused at
// the sender either way.
func TestSenderMeasuresDelegationTTLFromTheLinkItself(t *testing.T) {
	minter, delegate, leaf := newSigner(t), newSigner(t), newSigner(t)
	const hour = uint64(3_600_000)
	ahead := FreshnessNow() + Skew() + 2*hour

	// A-b: dated two hours past now + S, living 30 minutes. Clamped, its TTL
	// reads as 2.5 h, over the 1 h cap; unclamped it is 30 minutes.
	cap, included := senderChain(t, minter, delegate, leaf, hour, ahead, ahead+hour/2)
	if !MintedFor(cap, included, minter.kp.PeerID(), leaf.identity.ContentHash) {
		t.Fatal("A-b: the sender refused a forward-dated link on its own clock; the target's clock decides it (-A A2)")
	}
	if err := VerifyChainStructure(cap, included, minter.kp.PeerID()); err == nil {
		t.Fatal("A-b: the target's verdict no longer clamps created_at to F + S (§5.7)")
	}

	// A-d (control): the link's own bytes exceed the cap.
	now := FreshnessNow()
	over, overIncluded := senderChain(t, minter, delegate, leaf, hour, now, now+2*hour)
	if MintedFor(over, overIncluded, minter.kp.PeerID(), leaf.identity.ContentHash) {
		t.Fatal("A-d: a link whose expires_at − created_at exceeds max_delegation_ttl was sent (-A A1 keeps it)")
	}

	// And the in-bounds link itself, so a sender that refuses everything
	// cannot pass A-b's half above.
	ok, okIncluded := senderChain(t, minter, delegate, leaf, hour, now, now+hour/2)
	if !MintedFor(ok, okIncluded, minter.kp.PeerID(), leaf.identity.ContentHash) {
		t.Fatal("control: an in-bounds link was refused at the sender")
	}
}
