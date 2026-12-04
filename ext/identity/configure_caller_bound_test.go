package identity

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/attestation"
	"go.entitychurch.org/entity-core-go/ext/quorum"
)

// TestConfigureControllerGrantsAreBoundedByTheCaller pins core
// post-0.8.3.25 rev 12 S-15 at EXTENSION-IDENTITY §6.0a: the controller cap
// is a root this peer signs at the caller's request, so controller_grants
// beyond the caller's presented capability are 403 scope_exceeds_authority,
// refused before any phase runs. This is the hole 3f7b24e "fixed" by
// stripping one handler name; S-15 bounds the whole grant.
func TestConfigureControllerGrantsAreBoundedByTheCaller(t *testing.T) {
	kp, _ := crypto.Generate()
	identity, _ := kp.IdentityEntity()
	caller, _ := crypto.Generate()
	callerID, _ := caller.IdentityEntity()
	g := func(res string) types.GrantEntry {
		return types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{res}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
		}
	}
	callerCap, err := types.CapabilityTokenData{
		Grants:  []types.GrantEntry{g("system/type/*")},
		Granter: types.SingleSigGranter(identity.ContentHash),
		Grantee: callerID.ContentHash,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
	att := attestation.NewHandler()
	att.SetupStore(cs, li, kp.PeerID())
	q := quorum.NewHandler()
	q.SetupStore(cs, li, kp.PeerID())
	q.SetupAttestation(att)
	h := NewHandler()
	h.SetupAuthority(kp, identity)
	h.SetupStore(cs, li, kp.PeerID())
	if err := h.SetupSubstrate(att, q); err != nil {
		t.Fatal(err)
	}
	params, err := types.IdentityConfigureRequestData{ControllerGrants: []types.GrantEntry{g("/*/*")}}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h.Handle(context.Background(), &handler.Request{Operation: "configure", Params: params,
		Context: &handler.HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: kp.PeerID(),
			AuthorHash: callerID.ContentHash, CallerCapability: callerCap}})
	if err != nil {
		t.Fatal(err)
	}
	var e types.ErrorData
	if resp.Status != 403 || ecf.Decode(resp.Result.Data, &e) != nil || e.Code != "scope_exceeds_authority" {
		t.Fatalf("controller_grants beyond the caller's capability: %d %q, want 403 scope_exceeds_authority", resp.Status, e.Code)
	}
}
