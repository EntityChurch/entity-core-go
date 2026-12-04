package role

import (
	"testing"

	corecap "go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Core rev 3 S-7 makes markers the sole revocation authority: a capability's
// storage path is an index, and unbinding it revokes nothing. Until rev 3 the
// role layer revoked ONLY by unbinding, so dropping the path branch from
// is_revoked without these markers would have turned unassign, exclude and
// re-derive into silent no-ops. Each test below sweeps a role-derived token
// and asserts the chain is revoked by marker alone.

func roleMarkerFixture(t *testing.T) (*handler.HandlerContext, hash.Hash, string) {
	t.Helper()
	cs := store.NewMemoryContentStore()
	li := store.NewMemoryLocationIndex()
	var seed [32]byte
	seed[0] = 0x51
	local := crypto.FromSeed(seed)
	ident, err := local.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.Put(ident); err != nil {
		t.Fatal(err)
	}
	hctx := &handler.HandlerContext{
		LocalPeerID:       local.PeerID(),
		LocalIdentityHash: ident.ContentHash,
		Store:             cs,
		LocationIndex:     li,
	}
	return hctx, makeFakeHash(0x77), "ctx1"
}

func bindRoleDerivedToken(t *testing.T, hctx *handler.HandlerContext, context string, peer hash.Hash, createdAt uint64) entity.Entity {
	t.Helper()
	exp := createdAt + 1000
	tok, err := types.CapabilityTokenData{Grantee: peer, CreatedAt: createdAt, ExpiresAt: &exp}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hctx.Store.Put(tok); err != nil {
		t.Fatal(err)
	}
	if _, err := hctx.TreeSet(RoleDerivedTokenPath(context, peer, tok.ContentHash), tok.ContentHash, "test-bind"); err != nil {
		t.Fatal(err)
	}
	return tok
}

func assertRevokedByMarker(t *testing.T, hctx *handler.HandlerContext, tok entity.Entity) {
	t.Helper()
	if !corecap.IsRevoked(tok, corecap.RevocationContext{ContentStore: hctx.Store, LocationIndex: hctx.LocationIndex}) {
		t.Fatal("swept role-derived token is not revoked: the sweep wrote no marker (S-7 rev 3: a path unbind revokes nothing)")
	}
	mh, ok := hctx.LocationIndex.Get(corecap.RevocationPathFor(tok.ContentHash))
	if !ok {
		t.Fatal("no marker bound")
	}
	ent, _ := hctx.Store.Get(mh)
	var m types.CapabilityRevocationData
	if err := ecf.Decode(ent.Data, &m); err != nil {
		t.Fatal(err)
	}
	if m.RevokedBy != hctx.LocalIdentityHash {
		t.Errorf("revoked_by = %s, want this peer's identity (no caller attached)", m.RevokedBy)
	}
	if m.ExpiresAt == nil {
		t.Error("expires_at not copied from the revoked capability")
	}
}

func TestRoleSweepWritesMarker_ExcludeAll(t *testing.T) {
	hctx, peer, c := roleMarkerFixture(t)
	tok := bindRoleDerivedToken(t, hctx, c, peer, 100)
	if got := sweepRoleDerivedTokens(hctx, c, peer); len(got) != 1 {
		t.Fatalf("swept %d, want 1", len(got))
	}
	assertRevokedByMarker(t, hctx, tok)
}

func TestRoleSweepWritesMarker_UnassignOne(t *testing.T) {
	hctx, peer, c := roleMarkerFixture(t)
	tok := bindRoleDerivedToken(t, hctx, c, peer, 100)
	link, err := types.RoleDerivedTokenLinkData{TokenHash: tok.ContentHash, IssuedAt: 100}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hctx.Store.Put(link); err != nil {
		t.Fatal(err)
	}
	if _, err := hctx.TreeSet(DerivedTokenLinkPath(c, peer, "editor"), link.ContentHash, "test-bind"); err != nil {
		t.Fatal(err)
	}
	if got := sweepRoleDerivedTokensForRole(hctx, c, peer, "editor"); len(got) != 1 {
		t.Fatalf("swept %d, want 1", len(got))
	}
	assertRevokedByMarker(t, hctx, tok)
}

func TestRoleSweepWritesMarker_ReDeriveKeepsNew(t *testing.T) {
	hctx, peer, c := roleMarkerFixture(t)
	old := bindRoleDerivedToken(t, hctx, c, peer, 100)
	fresh := bindRoleDerivedToken(t, hctx, c, peer, 200)
	if got := sweepRoleDerivedTokensExcluding(hctx, c, peer, fresh.ContentHash); len(got) != 1 {
		t.Fatalf("swept %d, want 1", len(got))
	}
	assertRevokedByMarker(t, hctx, old)
	if corecap.IsRevoked(fresh, corecap.RevocationContext{ContentStore: hctx.Store, LocationIndex: hctx.LocationIndex}) {
		t.Fatal("re-derive revoked T_new")
	}
}
