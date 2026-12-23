package protocol

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Core -N rule 4 on a result deliver_token (ENTITY-CORE-PROTOCOL §6.2 Mints at
// a caller's request, §5.7 mint_caveats; EXTENSION-CONTINUATION §3.6a Bounded
// by the installer, which is rules 1-4 (-N Am. 1 §10.7); -N Am. 1 §10.5: a
// mint at a caller's request stands as a child of the caller's leaf). The
// window is the capability the token is minted at the request of: the
// resumer's at a resume, the dispatch_capability at an advance.
func TestDeliverTokenIsBoundedByTheCallersDelegationCaveats_RuleFour(t *testing.T) {
	var captured capturedDispatch
	d, _, localIdentity := newDeliveryDispatcher(t, &captured)
	d.Registry.Register("system/inbox", inboxStub{})
	deliverTo := &types.DeliverySpec{URI: "entity://" + string(d.LocalPeerID) + "/system/inbox/rule4", Operation: "receive"}

	window := func(t *testing.T, cav *types.DelegationCaveats) entity.Entity {
		t.Helper()
		exp := capability.FreshnessNow() + 24*3600_000
		w, err := types.CapabilityTokenData{
			Grants:            []types.GrantEntry{{Handlers: types.CapabilityScope{Include: []string{"*"}}, Resources: types.CapabilityScope{Include: []string{"/*/*"}}, Operations: types.CapabilityScope{Include: []string{"*"}}}},
			Granter:           types.SingleSigGranter(localIdentity.ContentHash),
			Grantee:           localIdentity.ContentHash,
			CreatedAt:         capability.FreshnessNow(),
			ExpiresAt:         &exp,
			Nonce:             capability.NewNonce(),
			DelegationCaveats: cav,
		}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	mint := func(t *testing.T, w entity.Entity) (types.CapabilityTokenData, error) {
		t.Helper()
		capEnt, _, _, err := d.mintDeliverToken(d.LocalPeerID, deliverTo, w, nil)
		if err != nil {
			return types.CapabilityTokenData{}, err
		}
		td, derr := types.CapabilityTokenDataFromEntity(capEnt)
		if derr != nil {
			t.Fatal(derr)
		}
		return td, nil
	}
	u := func(v uint64) *uint64 { return &v }

	// Control: a caller with no caveats imposes none.
	td, err := mint(t, window(t, nil))
	if err != nil {
		t.Fatalf("control: %v", err)
	}
	if td.DelegationCaveats != nil {
		t.Fatalf("control: the token carries %+v, want no delegation_caveats", td.DelegationCaveats)
	}
	if td.ExpiresAt == nil || *td.ExpiresAt-td.CreatedAt <= 60_000 {
		t.Fatalf("control: expires_at %v, created_at %d: want the unclamped lifetime", td.ExpiresAt, td.CreatedAt)
	}

	// max_delegation_depth 2 on the caller's leaf: the token is one hop down
	// and carries the 1 that remains.
	td, err = mint(t, window(t, &types.DelegationCaveats{MaxDelegationDepth: u(2)}))
	if err != nil {
		t.Fatalf("depth 2: %v", err)
	}
	if td.DelegationCaveats == nil || td.DelegationCaveats.MaxDelegationDepth == nil || *td.DelegationCaveats.MaxDelegationDepth != 1 {
		t.Fatalf("depth 2: the token carries %+v, want max_delegation_depth 1", td.DelegationCaveats)
	}

	// max_delegation_ttl 60000: the lifetime is clamped within it, never refused.
	td, err = mint(t, window(t, &types.DelegationCaveats{MaxDelegationTTL: u(60_000)}))
	if err != nil {
		t.Fatalf("ttl: %v", err)
	}
	if td.ExpiresAt == nil || *td.ExpiresAt > td.CreatedAt+60_000 {
		t.Fatalf("ttl: expires_at %v, created_at %d: want no later than created_at + 60000", td.ExpiresAt, td.CreatedAt)
	}

	// no_delegation: the mint is refused, 403 capability_denied, before
	// anything is signed.
	yes := true
	denied := window(t, &types.DelegationCaveats{NoDelegation: &yes})
	if _, err := mint(t, denied); !capability.IsMintCaveatDenied(err) {
		t.Fatalf("no_delegation: %v, want a rule-4 refusal", err)
	}
	_, refused := d.resultDeliverToken(d.LocalPeerID, handler.ExecuteOpts{DeliverTo: deliverTo, Capability: denied}, &handler.HandlerContext{}, "the delivery")
	if refused == nil || refused.Status != 403 || errCode(t, refused) != "capability_denied" {
		t.Fatalf("no_delegation at dispatch: %+v, want 403 capability_denied", refused)
	}

	// A token minted ahead that dropped the depth is not the token this
	// peer would mint, and is not presented.
	plain, sig, ident, err := d.mintDeliverToken(d.LocalPeerID, deliverTo, window(t, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.isTheTokenWeWouldMint(handler.DeliverToken{Capability: plain, Signature: sig, Identity: ident}, d.LocalPeerID, deliverTo,
		window(t, &types.DelegationCaveats{MaxDelegationDepth: u(2)}), nil); err == nil {
		t.Fatal("a token minted ahead without the depth that remains was accepted for a caveated window")
	}
}
