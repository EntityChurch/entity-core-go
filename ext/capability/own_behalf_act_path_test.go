package capability

import (
	"context"
	"testing"
	"time"

	corecap "go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestAHandlersOwnBehalfConfigureAndRevokeAreJudgedByItsGrant (B-466, §6.2):
// a handler acting on its own behalf (no caller, not the peer's own act) runs
// under its own grant. configure's and revoke's path checks read the caller's
// capability alone until 2026-12-09, so both refused such an act 403 before
// the grant was read, and configure's own-behalf bound was unreachable. Red
// before: every "admitted" arm answered 403 capability_denied.
func TestAHandlersOwnBehalfConfigureAndRevokeAreJudgedByItsGrant(t *testing.T) {
	kp, _ := crypto.Generate()
	identity, _ := kp.IdentityEntity()
	cs := store.NewMemoryContentStore()
	if _, err := cs.Put(identity); err != nil {
		t.Fatal(err)
	}
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
	h := NewHandler()
	h.SetupAuthority(kp, identity)

	read := types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"system/type/*"}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
	}
	revokeAt := func(res string) types.GrantEntry {
		return types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"system/capability"}},
			Resources:  types.CapabilityScope{Include: []string{res}},
			Operations: types.CapabilityScope{Include: []string{"revoke"}},
		}
	}
	exp := uint64(time.Now().UnixMilli()) + 3_600_000
	grantOf := func(gs ...types.GrantEntry) entity.Entity {
		t.Helper()
		e, err := types.CapabilityTokenData{Grants: gs, Granter: types.SingleSigGranter(identity.ContentHash),
			Grantee: identity.ContentHash, CreatedAt: uint64(time.Now().UnixMilli()) - 1000, ExpiresAt: &exp}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	ownBehalf := func(grant entity.Entity) *handler.HandlerContext {
		return &handler.HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: kp.PeerID(),
			HandlerPattern: "system/capability", LocalIdentityHash: identity.ContentHash, SubDispatchGrant: grant}
	}
	do := func(hctx *handler.HandlerContext, op string, params entity.Entity) (uint, string) {
		t.Helper()
		resp, err := h.Handle(context.Background(), &handler.Request{Operation: op, Params: params, Context: hctx})
		if err != nil {
			t.Fatal(err)
		}
		var e types.ErrorData
		if resp.Status != 200 {
			_ = ecf.Decode(resp.Result.Data, &e)
		}
		return resp.Status, e.Code
	}
	entry := func(gs ...types.GrantEntry) entity.Entity {
		t.Helper()
		e, err := types.CapabilityPolicyEntryData{PeerPattern: "default", Grants: gs}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		return e
	}

	// configure
	withConfigure := grantOf(read, configureGrant)
	if st, code := do(ownBehalf(grantOf(read)), "configure", entry(read)); st != 403 || code != "capability_denied" {
		t.Fatalf("own-behalf configure, grant not covering the policy path: %d %q, want 403 capability_denied", st, code)
	}
	wide := read
	wide.Resources = types.CapabilityScope{Include: []string{"/*/*"}}
	if st, code := do(ownBehalf(withConfigure), "configure", entry(wide)); st != 403 || code != "scope_exceeds_authority" {
		t.Fatalf("own-behalf configure, an entry beyond the grant: %d %q, want 403 scope_exceeds_authority", st, code)
	}
	if st, code := do(ownBehalf(withConfigure), "configure", entry(read)); st != 200 {
		t.Fatalf("own-behalf configure within its grant: %d %q, want 200", st, code)
	}
	if e := boundEntry(t, cs, li); e.MintedUnder == nil || *e.MintedUnder != withConfigure.ContentHash {
		t.Fatalf("the entry's minted_under is %v, want the handler's grant it ran under", e.MintedUnder)
	}

	// revoke
	params := func(target hash.Hash) entity.Entity {
		t.Helper()
		e, err := types.CapabilityRevokeRequestData{Token: target}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	narrow := hash.Hash{Digest: [64]byte{0x31}}
	if st, code := do(ownBehalf(grantOf(revokeAt("app/only/*"))), "revoke", params(narrow)); st != 403 || code != "capability_denied" {
		t.Fatalf("own-behalf revoke, grant not covering the marker: %d %q, want 403 capability_denied", st, code)
	}
	if _, bound := li.Get(corecap.RevocationPathFor(narrow)); bound {
		t.Fatal("a refused revoke wrote its marker anyway")
	}
	covered := hash.Hash{Digest: [64]byte{0x32}}
	if st, code := do(ownBehalf(grantOf(revokeAt("system/capability/revocations/*"))), "revoke", params(covered)); st != 200 {
		t.Fatalf("own-behalf revoke covered by its grant: %d %q, want 200", st, code)
	}

	// At no authority at all, both refuse.
	none := ownBehalf(entity.Entity{})
	if st, code := do(none, "configure", entry(read)); st != 403 || code != "capability_denied" {
		t.Fatalf("configure at no authority: %d %q, want 403 capability_denied", st, code)
	}
	if st, code := do(none, "revoke", params(hash.Hash{Digest: [64]byte{0x33}})); st != 403 || code != "capability_denied" {
		t.Fatalf("revoke at no authority: %d %q, want 403 capability_denied", st, code)
	}
}
