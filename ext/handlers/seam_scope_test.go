package handlers

import (
	"context"
	"encoding/hex"
	"testing"

	corecap "go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestRegisteredGrantNamesASeamOnlyForANamedRegistrant pins core rev 10 §7's
// mint-side half on handler registration. A handler's grant is a root this
// peer self-issues from the registrant's requested_scope (§6.2), and a root
// that names system/validate/ passes the seam gate — so on an open-access peer
// a stranger could register a handler naming a seam and invoke it. A root this
// peer mints names a seam only for a key an exact-match policy entry names, or
// for this peer itself.
//
// Mutation witness: removing the WithoutSeamNames call in handleRegister
// reddens the stranger arm.
func TestRegisteredGrantNamesASeamOnlyForANamedRegistrant(t *testing.T) {
	kp, _ := crypto.Generate()
	identity, _ := kp.IdentityEntity()
	h := NewHandler()
	h.SetupAuthority(kp, identity)
	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))

	scope := []types.GrantEntry{
		{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"*"}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
		},
		{
			Handlers:   types.CapabilityScope{Include: []string{corecap.SeamsPrefix + "clock"}},
			Resources:  types.CapabilityScope{Include: []string{"*"}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
		},
	}
	register := func(pattern string, author hash.Hash, authorPeer crypto.PeerID) types.CapabilityTokenData {
		t.Helper()
		reqEnt, _ := types.RegisterRequestData{
			Manifest:       types.HandlerManifestData{Pattern: pattern, Name: pattern, Operations: map[string]types.HandlerOperationSpec{"go": {InputType: "primitive/any", OutputType: "primitive/any"}}},
			RequestedScope: scope,
		}.ToEntity()
		hctx := &handler.HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: kp.PeerID(),
			AuthorHash: author, Author: authorPeer,
			Resource: &types.ResourceTarget{Targets: []string{"system/handler/" + pattern}}}
		resp, err := h.Handle(context.Background(), &handler.Request{Operation: "register", Params: reqEnt, Context: hctx})
		if err != nil || resp.Status != 200 {
			t.Fatalf("register %s: status %v err %v", pattern, resp, err)
		}
		gh, ok := li.Get("system/capability/grants/" + pattern)
		if !ok {
			t.Fatalf("no grant bound for %s", pattern)
		}
		ge, _ := cs.Get(gh)
		g, err := types.CapabilityTokenDataFromEntity(ge)
		if err != nil {
			t.Fatal(err)
		}
		return g
	}

	strangerKP, _ := crypto.Generate()
	stranger, _ := strangerKP.IdentityEntity()
	g := register("app/by-stranger", stranger.ContentHash, strangerKP.PeerID())
	if corecap.RootNamesSeams(g) {
		t.Fatal("a stranger registered a handler whose requested_scope names system/validate/clock and its grant names the seam — a root a stranger can have minted reaches the seam gate (rev 10 §7)")
	}
	if len(g.Grants) != 1 {
		t.Fatalf("the stranger's grant should keep its non-seam entry and drop only the seam: %d entries", len(g.Grants))
	}

	if g := register("app/by-self", identity.ContentHash, kp.PeerID()); !corecap.RootNamesSeams(g) {
		t.Fatal("this peer registering its own handler lost the seam its requested_scope named — the strip must apply only to keys the operator did not name")
	}

	namedKP, _ := crypto.Generate()
	named, _ := namedKP.IdentityEntity()
	pattern := hex.EncodeToString(named.ContentHash.Bytes())
	entry, _ := types.CapabilityPolicyEntryData{PeerPattern: pattern, Grants: scope}.ToEntity()
	eh, _ := cs.Put(entry)
	_ = li.Set("system/capability/policy/"+pattern, eh)
	if g := register("app/by-named", named.ContentHash, namedKP.PeerID()); !corecap.RootNamesSeams(g) {
		t.Fatal("a key an exact-match policy entry names lost the seam its requested_scope named")
	}
}
