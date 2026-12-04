package capability

import (
	"context"
	"testing"

	corecap "go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestRevokeIsBoundedByItsResource pins core post-0.8.3.25 rev 13 S-7 (K-23's
// revoke-resource arm, keystone F94): revoke's resource is the marker it
// writes, system/capability/revocations/{hex(target)}. A grant covering
// revoke whose resources do not cover that path is 403 capability_denied and
// writes no marker; one that does cover it revokes.
func TestRevokeIsBoundedByItsResource(t *testing.T) {
	kp, _ := crypto.Generate()
	identity, _ := kp.IdentityEntity()
	caller, _ := crypto.Generate()
	callerID, _ := caller.IdentityEntity()
	cs := store.NewMemoryContentStore()
	if _, err := cs.Put(identity); err != nil {
		t.Fatal(err)
	}
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
	h := NewHandler()
	h.SetupAuthority(kp, identity)

	revoke := func(resource string, target hash.Hash) *handler.Response {
		t.Helper()
		callerCap, err := types.CapabilityTokenData{
			Grants: []types.GrantEntry{{
				Handlers:   types.CapabilityScope{Include: []string{"system/capability"}},
				Resources:  types.CapabilityScope{Include: []string{resource}},
				Operations: types.CapabilityScope{Include: []string{"revoke"}},
			}},
			Granter: types.SingleSigGranter(identity.ContentHash),
			Grantee: callerID.ContentHash,
		}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		params, err := types.CapabilityRevokeRequestData{Token: target}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		hctx := &handler.HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: kp.PeerID(),
			AuthorHash: callerID.ContentHash, CallerCapability: callerCap, HandlerPattern: "system/capability"}
		resp, err := h.Handle(context.Background(), &handler.Request{Operation: "revoke", Params: params, Context: hctx})
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	narrow := hash.Hash{Digest: [64]byte{0x11}}
	resp := revoke("app/only/*", narrow)
	var e types.ErrorData
	if resp.Status != 403 || ecf.Decode(resp.Result.Data, &e) != nil || e.Code != "capability_denied" {
		t.Fatalf("a revoke grant scoped to app/only/*: %d %q, want 403 capability_denied", resp.Status, e.Code)
	}
	if _, bound := li.Get(corecap.RevocationPathFor(narrow)); bound {
		t.Fatal("a refused revoke wrote its marker anyway")
	}

	covered := hash.Hash{Digest: [64]byte{0x22}}
	if resp := revoke("system/capability/revocations/*", covered); resp.Status != 200 {
		t.Fatalf("a revoke grant covering the marker path: %d, want 200", resp.Status)
	}
	if _, bound := li.Get(corecap.RevocationPathFor(covered)); !bound {
		t.Fatal("a permitted revoke wrote no marker")
	}
}
