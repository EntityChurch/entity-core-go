package identity

import (
	"encoding/hex"
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestControllerCapRootNamesASeamOnlyForNamedParties pins core rev 10 §7's
// mint-side half on IDENTITY. configure's local peer→controller cap is a ROOT
// signed by this peer, its grants are the caller's `controller_grants` params
// field, and the only check on the controller is that its certificate verifies
// under a quorum the caller names. So on an open-access peer a stranger who
// builds its own quorum could have go mint a root naming system/validate/clock
// to a key it holds. On the dispatch path a root names a seam only when the
// author and the controller are each this peer or a key an exact-match policy
// entry names. The L0 Startup path is the operator's act and is left as it is.
//
// Mutation witness: removing the strip in hctxWriter.controllerGrants reddens
// the stranger arm.
func TestControllerCapRootNamesASeamOnlyForNamedParties(t *testing.T) {
	kp, _ := crypto.Generate()
	local, _ := kp.IdentityEntity()
	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
	_, _ = cs.Put(local)

	grants := []types.GrantEntry{
		{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}, Resources: types.CapabilityScope{Include: []string{"*"}}, Operations: types.CapabilityScope{Include: []string{"get"}}},
		{Handlers: types.CapabilityScope{Include: []string{capability.SeamsPrefix + "clock"}}, Resources: types.CapabilityScope{Include: []string{"*"}}, Operations: types.CapabilityScope{Include: []string{"*"}}},
	}
	issueVia := func(w configureWriter, controller hash.Hash) types.CapabilityTokenData {
		t.Helper()
		h, err := issueLocalPeerToControllerCap(w, kp, local, controller, grants)
		if err != nil {
			t.Fatal(err)
		}
		e, _ := cs.Get(h)
		d, err := types.CapabilityTokenDataFromEntity(e)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	dispatch := func(author, controller hash.Hash) types.CapabilityTokenData {
		t.Helper()
		hctx := &handler.HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: kp.PeerID(), AuthorHash: author}
		return issueVia(&hctxWriter{hctx: hctx, local: local.ContentHash}, controller)
	}

	strangerKP, _ := crypto.Generate()
	stranger, _ := strangerKP.IdentityEntity()
	d := dispatch(stranger.ContentHash, stranger.ContentHash)
	if capability.RootNamesSeams(d) {
		t.Fatal("a stranger configured itself as controller with controller_grants naming system/validate/clock and the controller cap root names the seam (rev 10 §7)")
	}
	if len(d.Grants) != 1 {
		t.Fatalf("only the seam entry should go: %d entries left", len(d.Grants))
	}

	namedKP, _ := crypto.Generate()
	named, _ := namedKP.IdentityEntity()
	p := hex.EncodeToString(named.ContentHash.Bytes())
	entry, _ := types.CapabilityPolicyEntryData{PeerPattern: p, Grants: grants}.ToEntity()
	eh, _ := cs.Put(entry)
	_ = li.Set("system/capability/policy/"+p, eh)

	if capability.RootNamesSeams(dispatch(stranger.ContentHash, named.ContentHash)) {
		t.Fatal("a stranger configuring a named controller with a seam-naming grant kept the seam — the caller chose it, and the operator did not name the caller")
	}
	if !capability.RootNamesSeams(dispatch(local.ContentHash, named.ContentHash)) {
		t.Fatal("this peer configuring an operator-named controller lost the seam")
	}
	if !capability.RootNamesSeams(issueVia(&startupWriter{cs: cs, li: li}, stranger.ContentHash)) {
		t.Fatal("the L0 Startup path is the operator's act and must mint the grants it was given")
	}
}
