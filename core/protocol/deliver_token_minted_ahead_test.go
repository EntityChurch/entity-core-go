package protocol

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"
)

// A resume mints its deliver_token before it consumes the suspended entry
// (EXTENSION-CONTINUATION §3.7 R4, the resume draft DRAFT 1), through
// HandlerContext.MintDeliverToken, and presents it with WithDeliverToken. The
// dispatcher presents that token, and only when it is the one it would mint
// for this dispatch.

func mintAheadFixture(t *testing.T) (*Dispatcher, *capturedDispatch, entity.Entity, *types.DeliverySpec) {
	t.Helper()
	captured := &capturedDispatch{}
	d, _, localIdentity := newDeliveryDispatcher(t, captured)
	d.Registry.Register("system/inbox", inboxStub{})
	window := capability.FreshnessNow() + 5*60_000
	dispatchCap, err := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
		}},
		Granter:   types.SingleSigGranter(localIdentity.ContentHash),
		Grantee:   localIdentity.ContentHash,
		CreatedAt: capability.FreshnessNow() - 1000,
		ExpiresAt: &window,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	spec := &types.DeliverySpec{URI: "entity://" + string(d.LocalPeerID) + "/system/inbox/ahead", Operation: "receive"}
	return d, captured, dispatchCap, spec
}

// TestATokenMintedAheadIsTheOneTheDispatchPresents: the dispatch carries the
// token minted ahead, not a second one minted at dispatch.
func TestATokenMintedAheadIsTheOneTheDispatchPresents(t *testing.T) {
	d, captured, dispatchCap, spec := mintAheadFixture(t)
	remoteKP, _ := crypto.Generate()
	uri := "entity://" + string(remoteKP.PeerID()) + "/system/tree"
	hctx := &handler.HandlerContext{Origin: handler.OriginPeer, LocalPeerID: d.LocalPeerID}

	tok, refused := d.makeDeliverTokenMint(hctx)(uri, handler.WithCapability(dispatchCap), handler.WithDeliverTo(spec))
	if refused != nil {
		t.Fatalf("mint ahead refused: %d", refused.Status)
	}
	resp, err := d.makeLocalExecute(context.Background(), hctx)(context.Background(), uri, "get", entity.Entity{},
		handler.WithCapability(dispatchCap), handler.WithDeliverTo(spec), handler.WithDeliverToken(tok))
	if err != nil || resp == nil || resp.Status != 200 {
		t.Fatalf("dispatch: %v %+v", err, resp)
	}
	if len(captured.async) == 0 || captured.async[0] == nil {
		t.Fatal("no async delivery carried")
	}
	if got := captured.async[0].DeliverToken.ContentHash; got != tok.Capability.ContentHash {
		t.Fatalf("the dispatch presented deliver_token %s, not the one minted ahead %s — it minted a second", got, tok.Capability.ContentHash)
	}
	for _, e := range []entity.Entity{tok.Capability, tok.Signature, tok.Identity} {
		if _, ok := captured.async[0].Extras[e.ContentHash]; !ok {
			t.Fatalf("%s minted ahead does not ride the dispatch's included", e.Type)
		}
	}
}

// TestATokenMintedForAnotherDispatchIsNotPresented: a token minted ahead for
// another servicing peer, or another deliver_to, refuses the dispatch
// 400 missing_deliver_token and nothing leaves.
func TestATokenMintedForAnotherDispatchIsNotPresented(t *testing.T) {
	d, captured, dispatchCap, spec := mintAheadFixture(t)
	a, _ := crypto.Generate()
	b, _ := crypto.Generate()
	hctx := &handler.HandlerContext{Origin: handler.OriginPeer, LocalPeerID: d.LocalPeerID}
	mint := d.makeDeliverTokenMint(hctx)
	exec := d.makeLocalExecute(context.Background(), hctx)
	uriA := "entity://" + string(a.PeerID()) + "/system/tree"
	uriB := "entity://" + string(b.PeerID()) + "/system/tree"

	forA, refused := mint(uriA, handler.WithCapability(dispatchCap), handler.WithDeliverTo(spec))
	if refused != nil {
		t.Fatalf("mint for A refused: %d", refused.Status)
	}
	other := &types.DeliverySpec{URI: "entity://" + string(d.LocalPeerID) + "/system/inbox/other", Operation: "receive"}
	for _, arm := range []struct {
		name string
		uri  string
		spec *types.DeliverySpec
	}{
		{"another servicing peer", uriB, spec},
		{"another deliver_to", uriA, other},
	} {
		resp, err := exec(context.Background(), arm.uri, "get", entity.Entity{},
			handler.WithCapability(dispatchCap), handler.WithDeliverTo(arm.spec), handler.WithDeliverToken(forA))
		if err != nil {
			t.Fatal(err)
		}
		if ed, _ := types.ErrorDataFromEntity(resp.Result); resp.Status != 400 || ed.Code != "missing_deliver_token" {
			t.Fatalf("%s: %d %q, want 400 missing_deliver_token", arm.name, resp.Status, ed.Code)
		}
		if captured.uri != "" {
			t.Fatalf("%s: the dispatch left with a deliver_token minted for another", arm.name)
		}
	}
}

// TestAMintAheadRefusesAsTheDispatchWould: a closed window mints nothing
// ahead either (§6.2 rule 2): 403 capability_expired.
func TestAMintAheadRefusesAsTheDispatchWould(t *testing.T) {
	d, _, _, spec := mintAheadFixture(t)
	localIdentity, _ := d.LocalKeypair.IdentityEntity()
	ended := capability.FreshnessNow() - 60_000
	closed, _ := types.CapabilityTokenData{
		Grants:    []types.GrantEntry{{Handlers: types.CapabilityScope{Include: []string{"*"}}, Resources: types.CapabilityScope{Include: []string{"/*/*"}}, Operations: types.CapabilityScope{Include: []string{"*"}}}},
		Granter:   types.SingleSigGranter(localIdentity.ContentHash),
		Grantee:   localIdentity.ContentHash,
		CreatedAt: ended - 60_000,
		ExpiresAt: &ended,
	}.ToEntity()
	_, refused := d.makeDeliverTokenMint(&handler.HandlerContext{Origin: handler.OriginPeer, LocalPeerID: d.LocalPeerID})(
		"system/tree", handler.WithCapability(closed), handler.WithDeliverTo(spec))
	if refused == nil {
		t.Fatal("a mint ahead out of a closed window was made")
	}
	if ed, _ := types.ErrorDataFromEntity(refused.Result); refused.Status != 403 || ed.Code != "capability_expired" {
		t.Fatalf("%d %q, want 403 capability_expired", refused.Status, ed.Code)
	}
}
