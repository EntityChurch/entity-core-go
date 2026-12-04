package handlers

import (
	"context"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestRegisterRetentionEndsAtItsEvent is core C DRAFT 10's row *a core
// retention ends at its event*, for register: the chain register stores at a
// caller's request is held while the grant minted under it is bound, and
// only then. register of a handler whose chain contains a delegated link L
// that nothing else holds → L held; unregister → not held; a register at the
// same pattern with a chain without L → not held; one with L → held.
//
// Red before 2026-11-03 at the first step: register stored the chain
// (PersistCallerChain) and retained none of it, so L was never held and keep
// of its signature answered 404 target_not_held. And once retained, nothing
// released it at unregister.
func TestRegisterRetentionEndsAtItsEvent(t *testing.T) {
	kp, _ := crypto.Generate()
	identity, _ := kp.IdentityEntity()
	mid, _ := crypto.Generate()
	midID, _ := mid.IdentityEntity()
	caller, _ := crypto.Generate()
	callerID, _ := caller.IdentityEntity()
	now := uint64(time.Now().UnixMilli())
	exp := now + 3_600_000
	// Absolute at the local peer: a delegated link's relative scope reads in
	// its granter's frame (§5.5a), not the registering peer's.
	scope := []types.GrantEntry{treeGet("/" + string(kp.PeerID()) + "/system/type/*")}
	token := func(granter, grantee hash.Hash, parent *hash.Hash, nonce uint64) entity.Entity {
		e, err := types.CapabilityTokenData{Grants: scope, Granter: types.SingleSigGranter(granter),
			Grantee: grantee, Parent: parent, CreatedAt: now - 1000 - nonce, ExpiresAt: &exp}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	root := token(identity.ContentHash, midID.ContentHash, nil, 0)
	l := token(midID.ContentHash, callerID.ContentHash, &root.ContentHash, 0)  // L
	l2 := token(midID.ContentHash, callerID.ContentHash, &root.ContentHash, 1) // a chain without L

	h := NewHandler()
	h.SetupAuthority(kp, identity)
	cs := store.NewMemoryContentStore()
	cs.Put(identity)
	cs.Put(midID)
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
	held := func() bool { return noStoreErr(store.Held(cs, li, l.ContentHash)) }

	call := func(op string, presented entity.Entity) {
		t.Helper()
		params := entity.Entity{}
		if op == "register" {
			var err error
			params, err = types.RegisterRequestData{RequestedScope: scope, Manifest: types.HandlerManifestData{
				Pattern: "app/held", Name: "held",
				Operations: map[string]types.HandlerOperationSpec{"go": {InputType: "primitive/any", OutputType: "primitive/any"}},
			}}.ToEntity()
			if err != nil {
				t.Fatal(err)
			}
		}
		hctx := &handler.HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: kp.PeerID(),
			Resource:   &types.ResourceTarget{Targets: []string{"system/handler/app/held"}},
			AuthorHash: callerID.ContentHash, CallerCapability: presented,
			Included: map[hash.Hash]entity.Entity{root.ContentHash: root}}
		resp, err := h.Handle(context.Background(), &handler.Request{Operation: op, Params: params, Context: hctx})
		if err != nil {
			t.Fatal(err)
		}
		if resp.Status != 200 {
			e, _ := types.ErrorDataFromEntity(resp.Result)
			t.Fatalf("%s: %d %s %s, want 200", op, resp.Status, e.Code, e.Message)
		}
	}

	call("register", l)
	if !held() {
		t.Fatal("after register under a chain containing L, L is not held")
	}
	call("unregister", l)
	if held() {
		t.Fatal("after unregister, L is still held")
	}
	call("register", l2)
	if held() {
		t.Fatal("after a register whose chain does not contain L, L is held")
	}
	call("unregister", l2)
	call("register", l)
	if !held() {
		t.Fatal("after a register whose chain contains L, L is not held")
	}
}

// noStoreErr unwraps a (bool, error) store answer in a test; a store error
// fails loudly (these tests run on stores that do not fail).
func noStoreErr(b bool, err error) bool {
	if err != nil {
		panic(err)
	}
	return b
}
