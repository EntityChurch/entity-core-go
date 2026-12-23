package handler

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestPost084CAm6Row64_ActAuthorityIsTheSubDispatchsNeverThePropagated is core
// -C Amendment 6 row 64 at ActAuthority itself (§5.2 state (b); §6.8): where
// a context carries both a caller capability and the sub-dispatch's authority,
// an act is bounded by the sub-dispatch's. The dispatcher hands a child the
// same value in both fields since row 64, so this pins the accessor on its
// own: a caller capability covering system/capability/revocations/* and a
// SubDispatchGrant covering app/only/* → CheckActPath refuses the revocation
// path. Controls: at an entry (no SubDispatchGrant) the caller's capability
// is the authority and the path passes; the peer's own act is own.
//
// Red before: ActAuthority returned the caller capability ahead of
// SubDispatchGrant.
func TestPost084CAm6Row64_ActAuthorityIsTheSubDispatchsNeverThePropagated(t *testing.T) {
	kp, _ := crypto.Generate()
	id, _ := kp.IdentityEntity()
	cs := store.NewMemoryContentStore()
	if _, err := cs.Put(id); err != nil {
		t.Fatal(err)
	}
	tok := func(resource string) entity.Entity {
		t.Helper()
		e, err := types.CapabilityTokenData{Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/capability"}},
			Resources:  types.CapabilityScope{Include: []string{resource}},
			Operations: types.CapabilityScope{Include: []string{"revoke"}},
		}}, Granter: types.SingleSigGranter(id.ContentHash), Grantee: id.ContentHash, CreatedAt: capability.FreshnessNow() - 1000}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	propagated, deputy := tok("system/capability/revocations/*"), tok("app/only/*")
	path := "system/capability/revocations/00" + "64"
	ctx := func(caller, sub entity.Entity, origin DispatchOrigin) *HandlerContext {
		return &HandlerContext{Origin: origin, Store: cs, LocalPeerID: kp.PeerID(), HandlerPattern: "system/capability",
			CallerCapability: caller, SubDispatchGrant: sub}
	}

	sub := ctx(propagated, deputy, OriginRequest)
	if a, own := sub.ActAuthority(); own || a.ContentHash != deputy.ContentHash {
		t.Fatalf("ActAuthority at a sub-dispatch = %s (own %v), want the sub-dispatch's authority %s (row 64)", a.ContentHash, own, deputy.ContentHash)
	}
	if resp := sub.CheckActPath("revoke", path); resp == nil || resp.Status != 403 {
		t.Fatal("an act at a sub-dispatch passed on the propagated capability's coverage (row 64)")
	}
	entry := ctx(propagated, entity.Entity{}, OriginRequest)
	if a, own := entry.ActAuthority(); own || a.ContentHash != propagated.ContentHash {
		t.Fatalf("control: ActAuthority at an entry = %s, want the caller's capability", a.ContentHash)
	}
	if resp := entry.CheckActPath("revoke", path); resp != nil {
		t.Fatalf("control: the caller's own covering capability at an entry was refused: %d", resp.Status)
	}
	if _, own := ctx(entity.Entity{}, deputy, OriginPeer).ActAuthority(); !own {
		t.Fatal("control: the peer's own act is not own")
	}
	if a := (&HandlerContext{CallerCapability: deputy, PropagatedCallerCapability: propagated}).AttributionCapability(); a.ContentHash != propagated.ContentHash {
		t.Fatal("AttributionCapability is not the propagated initiator")
	}
}
