package capability

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// configureGrant covers configure at every policy entry: since -41-C F2 a
// caller's capability must cover the entry configure writes.
var configureGrant = types.GrantEntry{
	Handlers:   types.CapabilityScope{Include: []string{"system/capability"}},
	Resources:  types.CapabilityScope{Include: []string{PolicyPathPrefix + "/*"}},
	Operations: types.CapabilityScope{Include: []string{"configure"}},
}

// TestConfigureIsBoundedByItsResource pins -41-C F2's configure half:
// configure's resource is the entry it writes,
// system/capability/policy/{peer_pattern}. A configure grant whose resources
// cover one entry is 403 capability_denied at another and writes nothing
// there; at its own entry it writes.
func TestConfigureIsBoundedByItsResource(t *testing.T) {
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

	configure := func(resource, peerPattern string) *handler.Response {
		t.Helper()
		callerCap, err := types.CapabilityTokenData{
			Grants: []types.GrantEntry{{
				Handlers:   types.CapabilityScope{Include: []string{"system/capability"}},
				Resources:  types.CapabilityScope{Include: []string{resource}},
				Operations: types.CapabilityScope{Include: []string{"configure"}},
			}},
			Granter: types.SingleSigGranter(identity.ContentHash),
			Grantee: callerID.ContentHash,
		}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		params, err := types.CapabilityPolicyEntryData{PeerPattern: peerPattern, Grants: []types.GrantEntry{}}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		hctx := &handler.HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: kp.PeerID(),
			AuthorHash: callerID.ContentHash, CallerCapability: callerCap, HandlerPattern: "system/capability"}
		resp, err := h.Handle(context.Background(), &handler.Request{Operation: "configure", Params: params, Context: hctx})
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	resp := configure(PolicyPathPrefix+"/"+policyFallbackSegment+"-not", policyFallbackSegment)
	var e types.ErrorData
	if resp.Status != 403 || ecf.Decode(resp.Result.Data, &e) != nil || e.Code != "capability_denied" {
		t.Fatalf("a configure grant covering another entry, at default: %d %q, want 403 capability_denied", resp.Status, e.Code)
	}
	if _, bound := li.Get(PolicyPathPrefix + "/" + policyFallbackSegment); bound {
		t.Fatal("a refused configure wrote its entry anyway")
	}

	if resp := configure(PolicyPathPrefix+"/"+policyFallbackSegment, policyFallbackSegment); resp.Status != 200 {
		t.Fatalf("a configure grant covering the entry: %d, want 200", resp.Status)
	}
	if _, bound := li.Get(PolicyPathPrefix + "/" + policyFallbackSegment); !bound {
		t.Fatal("a permitted configure wrote no entry")
	}
}
