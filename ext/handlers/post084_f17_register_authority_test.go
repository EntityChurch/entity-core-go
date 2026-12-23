package handlers

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestPost084F17_ARegisterMintsUnderTheAuthorityItsAccessRunsUnder is core -F
// Amendment 5 row F-17 (§14.5), in process: a handler H whose grant covers
// register at P and nothing else, with no caller (an autonomous
// sub-dispatch: no caller capability, the dispatch not the peer's own act,
// H's grant the authority dispatch checked), registers at P a handler
// requesting system/tree get on app/* → 403 scope_exceeds_authority, nothing
// installed. Control: the peer's own act registers the same handler →
// installed, its grant carrying no minted_under. And with no authority at all
// (no caller, no handler grant, not the peer's own act) → 403
// capability_denied. Before F17 the null read as the peer's own act, and H's
// register installed the handler holding app/*.
func TestPost084F17_ARegisterMintsUnderTheAuthorityItsAccessRunsUnder(t *testing.T) {
	kp, _ := crypto.Generate()
	identity, _ := kp.IdentityEntity()
	h := NewHandler()
	h.SetupAuthority(kp, identity)
	cs := store.NewMemoryContentStore()
	if _, err := cs.Put(identity); err != nil {
		t.Fatal(err)
	}
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
	hGrant, err := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/handler"}},
			Resources:  types.CapabilityScope{Include: []string{"system/handler/app/f17/*"}},
			Operations: types.CapabilityScope{Include: []string{"register"}},
		}},
		Granter:   types.SingleSigGranter(identity.ContentHash),
		Grantee:   identity.ContentHash,
		CreatedAt: 1000,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.Put(hGrant); err != nil {
		t.Fatal(err)
	}
	register := func(pattern string, mutate func(*handler.HandlerContext)) (uint, string) {
		t.Helper()
		reqEnt, err := types.RegisterRequestData{RequestedScope: []types.GrantEntry{treeGet("app/*")}, Manifest: types.HandlerManifestData{
			Pattern: pattern, Name: pattern,
			Operations: map[string]types.HandlerOperationSpec{"go": {InputType: "primitive/any", OutputType: "primitive/any"}},
		}}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		hctx := &handler.HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: kp.PeerID(),
			Resource: &types.ResourceTarget{Targets: []string{"system/handler/" + pattern}}}
		mutate(hctx)
		resp, err := h.Handle(context.Background(), &handler.Request{Operation: "register", Params: reqEnt, Context: hctx})
		if err != nil {
			t.Fatal(err)
		}
		var e types.ErrorData
		_ = ecf.Decode(resp.Result.Data, &e)
		return uint(resp.Status), e.Code
	}

	st, code := register("app/f17/h", func(c *handler.HandlerContext) { c.SubDispatchGrant = hGrant })
	if st != 403 || code != "scope_exceeds_authority" {
		t.Fatalf("F-17: H's own sub-dispatch registering app/* reach: %d %q, want 403 scope_exceeds_authority", st, code)
	}
	if _, bound := li.Get("app/f17/h"); bound {
		t.Fatal("F-17: refused, and the handler was installed anyway")
	}

	st, code = register("app/f17/none", func(*handler.HandlerContext) {})
	if st != 403 || code != "capability_denied" {
		t.Fatalf("no caller, no handler grant, not the peer's own act: %d %q, want 403 capability_denied", st, code)
	}

	st, code = register("app/f17/own", func(c *handler.HandlerContext) { c.Origin = handler.OriginPeer })
	if st != 200 {
		t.Fatalf("F-17 control (the peer's own act): %d %q, want installed", st, code)
	}
	if _, own := grantTokenFor(t, cs, li, "app/f17/own"); own.MintedUnder != nil {
		t.Fatalf("F-17 control: the peer's own registration carries minted_under %v, want none", own.MintedUnder)
	}

	// Within H's grant, H's own register mints under H's grant (rule 3).
	st, code = registerWithin(t, h, cs, li, kp.PeerID(), hGrant)
	if st != 200 {
		t.Fatalf("H registering within its grant: %d %q, want 200", st, code)
	}
	if _, g := grantTokenFor(t, cs, li, "app/f17/inner"); g.MintedUnder == nil || *g.MintedUnder != hGrant.ContentHash {
		t.Fatalf("H's register within its grant: minted_under %v, want H's grant", g.MintedUnder)
	}
}

func registerWithin(t *testing.T, h *Handler, cs store.ContentStore, li store.LocationIndex, peer crypto.PeerID, hGrant entity.Entity) (uint, string) {
	t.Helper()
	reqEnt, err := types.RegisterRequestData{RequestedScope: []types.GrantEntry{}, Manifest: types.HandlerManifestData{
		Pattern: "app/f17/inner", Name: "inner",
		Operations: map[string]types.HandlerOperationSpec{"go": {InputType: "primitive/any", OutputType: "primitive/any"}},
	}}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	hctx := &handler.HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: peer, SubDispatchGrant: hGrant,
		Resource: &types.ResourceTarget{Targets: []string{"system/handler/app/f17/inner"}}}
	resp, err := h.Handle(context.Background(), &handler.Request{Operation: "register", Params: reqEnt, Context: hctx})
	if err != nil {
		t.Fatal(err)
	}
	var e types.ErrorData
	_ = ecf.Decode(resp.Result.Data, &e)
	return uint(resp.Status), e.Code
}
