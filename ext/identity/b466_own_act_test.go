package identity

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestConfigureSubDispatchIsBoundedByItsAuthority_B466: IDENTITY configure
// authored by this peer, with no caller capability and not marked OriginPeer,
// is not the peer's own act (core §5.2, §6.2). Before B-466 its
// controller_grants were bounded by nothing. Now: no authority is 403
// capability_denied; under a sub-dispatching handler's grant, or a capability
// a request authored by this peer presents, controller_grants beyond it are
// 403 scope_exceeds_authority, and peer_config records what it ran under.
func TestConfigureSubDispatchIsBoundedByItsAuthority_B466(t *testing.T) {
	f := newRecordFixture(t)
	handlerGrant, err := types.CapabilityTokenData{
		Grants:  []types.GrantEntry{grantOn("system/type/*")},
		Granter: types.SingleSigGranter(f.local.ContentHash),
		Grantee: f.local.ContentHash,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	configure := func(sub, presented entity.Entity, grants []types.GrantEntry) (uint, string) {
		t.Helper()
		params, err := types.IdentityConfigureRequestData{TrustsQuorum: f.qID, ControllerGrants: grants}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		hctx := &handler.HandlerContext{Store: f.cs, LocationIndex: f.li, LocalPeerID: f.kp.PeerID(),
			AuthorHash: f.local.ContentHash, LocalIdentityHash: f.local.ContentHash, SubDispatchGrant: sub, CallerCapability: presented}
		resp, err := f.h.Handle(context.Background(), &handler.Request{Operation: "configure", Params: params, Context: hctx})
		if err != nil {
			t.Fatal(err)
		}
		var e types.ErrorData
		if resp.Status != 200 {
			_ = ecf.Decode(resp.Result.Data, &e)
		}
		return resp.Status, e.Code
	}
	beyond := []types.GrantEntry{grantOn("/*/*")}
	if st, code := configure(entity.Entity{}, entity.Entity{}, beyond); st != 403 || code != "capability_denied" {
		t.Fatalf("a sub-dispatch at no authority: %d %q, want 403 capability_denied", st, code)
	}
	if st, code := configure(handlerGrant, entity.Entity{}, beyond); st != 403 || code != "scope_exceeds_authority" {
		t.Fatalf("controller_grants beyond the sub-dispatching handler's grant: %d %q, want 403 scope_exceeds_authority", st, code)
	}
	if st, code := configure(entity.Entity{}, f.callerCap(nil), beyond); st != 403 || code != "scope_exceeds_authority" {
		t.Fatalf("authored by this peer, controller_grants beyond the capability it presents: %d %q, want 403 scope_exceeds_authority", st, code)
	}
	if _, ok := loadPeerConfig(f.cs, f.li, f.h.selfPeer()); ok {
		t.Fatal("a refused configure persisted peer_config")
	}
	if st, code := configure(handlerGrant, entity.Entity{}, []types.GrantEntry{grantOn("system/type/*")}); st != 200 {
		t.Fatalf("controller_grants within the handler's grant: %d %q, want 200", st, code)
	}
	if pc := f.peerConfig(); pc.MintedUnder == nil || *pc.MintedUnder != handlerGrant.ContentHash {
		t.Fatalf("peer_config minted_under = %v, want the handler's grant it ran under", pc.MintedUnder)
	}
}
