package handlers

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	corecap "go.entitychurch.org/entity-core-go/core/capability"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

func treeGet(resources ...string) types.GrantEntry {
	return types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: resources},
		Operations: types.CapabilityScope{Include: []string{"get"}},
	}
}

// TestRegisterIsBoundedByTheCaller pins core post-0.8.3.25 rev 14 S-15 at
// register (K-37, K-38): at a caller's request the handler's grant is within
// the registrant's presented capability — beyond it is 403
// scope_exceeds_authority; within it is exactly that grant, expiring with the
// token and recording it as parent; a handler that declares no scope gets an
// empty grant. Dispatch's grant check refuses the grant once the token is
// revoked (capability_revoked). The peer's own registration (no author) is
// not bounded by a caller and carries no parent.
func TestRegisterIsBoundedByTheCaller(t *testing.T) {
	kp, _ := crypto.Generate()
	identity, _ := kp.IdentityEntity()
	caller, _ := crypto.Generate()
	callerID, _ := caller.IdentityEntity()
	exp := uint64(time.Now().UnixMilli()) + 3_600_000
	callerCap, err := types.CapabilityTokenData{
		Grants:    []types.GrantEntry{treeGet("system/type/*")},
		Granter:   types.SingleSigGranter(identity.ContentHash),
		Grantee:   callerID.ContentHash,
		CreatedAt: uint64(time.Now().UnixMilli()) - 1000,
		ExpiresAt: &exp,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler()
	h.SetupAuthority(kp, identity)
	cs := store.NewMemoryContentStore()
	if _, err := cs.Put(identity); err != nil {
		t.Fatal(err)
	}
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))

	register := func(pattern string, scope []types.GrantEntry, author bool) (*handler.Response, *handler.HandlerContext) {
		t.Helper()
		reqEnt, err := types.RegisterRequestData{RequestedScope: scope, Manifest: types.HandlerManifestData{
			Pattern: pattern, Name: pattern,
			Operations: map[string]types.HandlerOperationSpec{"go": {InputType: "primitive/any", OutputType: "primitive/any"}},
		}}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		hctx := &handler.HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: kp.PeerID(),
			Resource: &types.ResourceTarget{Targets: []string{"system/handler/" + pattern}}}
		if author {
			hctx.AuthorHash, hctx.CallerCapability = callerID.ContentHash, callerCap
		} else {
			hctx.Origin = handler.OriginPeer // the peer's own act is explicit (-F F17)
		}
		resp, err := h.Handle(context.Background(), &handler.Request{Operation: "register", Params: reqEnt, Context: hctx})
		if err != nil {
			t.Fatal(err)
		}
		return resp, hctx
	}
	wide := []types.GrantEntry{treeGet("/*/*")}

	resp, _ := register("app/s15-wide", wide, true)
	var e types.ErrorData
	if resp.Status != 403 || ecf.Decode(resp.Result.Data, &e) != nil || e.Code != "scope_exceeds_authority" {
		t.Fatalf("a scope beyond the registrant's capability: %d %q, want 403 scope_exceeds_authority", resp.Status, e.Code)
	}
	if _, bound := li.Get("app/s15-wide"); bound {
		t.Fatal("a refused register bound the handler anyway")
	}

	within := []types.GrantEntry{treeGet("system/type/*")}
	if resp, _ := register("app/s15-within", within, true); resp.Status != 200 {
		t.Fatalf("a scope within the registrant's capability: %d, want 200", resp.Status)
	}
	if got := grantFor(t, cs, li, "app/s15-within"); len(got) != 1 || got[0].Resources.Include[0] != "system/type/*" {
		t.Fatalf("the grant is not exactly the requested scope: %+v", got)
	}
	grantEnt, td := grantTokenFor(t, cs, li, "app/s15-within")
	if td.ExpiresAt == nil || *td.ExpiresAt != exp {
		t.Fatalf("the grant's expires_at is %v, want the token's %d (rule 2)", td.ExpiresAt, exp)
	}
	if td.MintedUnder == nil || *td.MintedUnder != callerCap.ContentHash {
		t.Fatalf("the grant's minted_under is %v, want the registrant's token (rule 3, B C-10)", td.MintedUnder)
	}
	if td.Parent != nil {
		t.Fatalf("the grant carries parent %v: parent is §5.5's chain link only, S-15's is minted_under (B C-10)", *td.Parent)
	}
	verify := func() error {
		return corecap.VerifyHandlerGrant(grantEnt, types.LocalSignaturePath(grantEnt.ContentHash), identity.ContentHash, cs, li)
	}
	if err := verify(); err != nil {
		t.Fatalf("the grant does not verify while its parent is live: %v", err)
	}
	if err := li.Set(corecap.RevocationsRoot+"/"+hex.EncodeToString(callerCap.ContentHash.Bytes()), callerCap.ContentHash); err != nil {
		t.Fatal(err)
	}
	if err := verify(); !errors.Is(err, ecerrors.ErrCapabilityRevoked) {
		t.Fatalf("after the token was revoked the grant check answered %v; want its parent revoked (K-38)", err)
	}

	if resp, _ := register("app/s15-none", nil, true); resp.Status != 200 {
		t.Fatalf("no declared scope: %d, want 200", resp.Status)
	}
	if got := grantFor(t, cs, li, "app/s15-none"); len(got) != 0 {
		t.Fatalf("a caller's handler declaring no scope gets an empty grant, got %+v", got)
	}

	if resp, _ := register("app/s15-own", wide, false); resp.Status != 200 {
		t.Fatalf("the peer's own registration is not bounded by a caller: %d", resp.Status)
	}
	if _, own := grantTokenFor(t, cs, li, "app/s15-own"); own.MintedUnder != nil || own.Parent != nil || own.ExpiresAt != nil {
		t.Fatalf("the peer's own registration carries minted_under %v / parent %v / expires_at %v; want none", own.MintedUnder, own.Parent, own.ExpiresAt)
	}
}

// grantTokenFor reads the handler grant entity bound for pattern.
func grantTokenFor(t *testing.T, cs store.ContentStore, li store.LocationIndex, pattern string) (entity.Entity, types.CapabilityTokenData) {
	t.Helper()
	h, ok := li.Get("system/capability/grants/" + pattern)
	if !ok {
		t.Fatalf("no grant bound for %s", pattern)
	}
	ent, ok := cs.Get(h)
	if !ok {
		t.Fatalf("grant for %s not in store", pattern)
	}
	td, err := types.CapabilityTokenDataFromEntity(ent)
	if err != nil {
		t.Fatal(err)
	}
	return ent, td
}

// grantFor reads the handler grant bound for pattern.
func grantFor(t *testing.T, cs store.ContentStore, li store.LocationIndex, pattern string) []types.GrantEntry {
	t.Helper()
	for _, e := range li.List("system/capability/grants/") {
		ent, ok := cs.Get(e.Hash)
		if !ok || ent.Type != types.TypeCapToken {
			continue
		}
		if !strings.Contains(e.Path, pattern) {
			continue
		}
		td, err := types.CapabilityTokenDataFromEntity(ent)
		if err != nil {
			t.Fatal(err)
		}
		return td.Grants
	}
	t.Fatalf("no grant bound for %s", pattern)
	return nil
}
