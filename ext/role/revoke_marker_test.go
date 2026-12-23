package role

import (
	"errors"
	"testing"

	corecap "go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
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
	if m.Token != tok.ContentHash {
		t.Errorf("the marker names %s, not the swept token", m.Token)
	}
}

func TestRoleSweepWritesMarker_ExcludeAll(t *testing.T) {
	hctx, peer, c := roleMarkerFixture(t)
	tok := bindRoleDerivedToken(t, hctx, c, peer, 100)
	if got, err := sweepRoleDerivedTokens(hctx, c, peer); err != nil || len(got) != 1 {
		t.Fatalf("swept %d (err %v), want 1", len(got), err)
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
	if got, err := sweepRoleDerivedTokensForRole(hctx, c, peer, "editor"); err != nil || len(got) != 1 {
		t.Fatalf("swept %d (err %v), want 1", len(got), err)
	}
	assertRevokedByMarker(t, hctx, tok)
}

// N3: re-derive revokes the T_old its linkage named, by marker, and nothing
// else under the peer's prefix: a token bound beside it (another role's cap,
// a delegation the peer received) is not T_old.
func TestRoleSweepWritesMarker_ReDeriveRevokesOnlyTheLinkedOld(t *testing.T) {
	hctx, peer, c := roleMarkerFixture(t)
	old := bindRoleDerivedToken(t, hctx, c, peer, 100)
	beside := bindRoleDerivedToken(t, hctx, c, peer, 150)
	fresh := bindRoleDerivedToken(t, hctx, c, peer, 200)
	if got := revokeReDerivedOld(hctx, c, peer, old.ContentHash, fresh.ContentHash); len(got) != 1 || got[0] != old.ContentHash {
		t.Fatalf("revoked %v, want exactly T_old", got)
	}
	assertRevokedByMarker(t, hctx, old)
	rc := corecap.RevocationContext{ContentStore: hctx.Store, LocationIndex: hctx.LocationIndex}
	if corecap.IsRevoked(fresh, rc) {
		t.Fatal("re-derive revoked T_new")
	}
	if corecap.IsRevoked(beside, rc) {
		t.Fatal("re-derive revoked a token its linkage did not name (N3: the peer's other roles and received delegations)")
	}
	if got := revokeReDerivedOld(hctx, c, peer, hash.Hash{}, fresh.ContentHash); len(got) != 0 {
		t.Fatalf("no prior linkage revoked %v", got)
	}
}

// N1: an exclusion that arrives by sync revokes the excluded peer's caps by
// marker. The hook used to unbind only, which core §5.1 says revokes nothing.
func TestOnTreeChange_SyncedExclusionRevokesByMarker(t *testing.T) {
	hctx, peer, c := roleMarkerFixture(t)
	tok := bindRoleDerivedToken(t, hctx, c, peer, 100)
	h := NewHandler()
	h.SetupStore(hctx.Store, hctx.LocationIndex, hctx.LocalPeerID)
	kp, _ := crypto.Generate()
	id, _ := kp.IdentityEntity()
	h.SetupAuthority(kp, id)
	installOwnGrant(t, h)

	excl, err := types.RoleExclusionData{ExcludedBy: makeFakeHash(0x01), ExcludedAt: 500}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hctx.Store.Put(excl); err != nil {
		t.Fatal(err)
	}
	path := ExclusionPath(c, peer)
	if err := hctx.LocationIndex.Set(path, excl.ContentHash); err != nil {
		t.Fatal(err)
	}
	h.OnTreeChange(store.TreeChangeEvent{
		Path:       "/" + hctx.LocalPeerID.String() + "/" + path,
		Hash:       excl.ContentHash,
		ChangeType: store.ChangeCreated,
	})
	assertRevokedByMarker(t, hctx, tok)
	// The sweep also unbinds what it revoked (core -C Am. 8 §14: under
	// ROLE's grant, which must cover it; multi-peer role_sec_4 caught a
	// grant that covered only the marker, the unbinds failing silently).
	if _, still := hctx.LocationIndex.Get(RoleDerivedTokenPath(c, peer, tok.ContentHash)); still {
		t.Fatal("the swept token is still bound at its role-derived path")
	}
}

// listFails is a location index whose checked listing fails, as a store
// failure would. Its unchecked List answers empty, which is the fail-open
// the sweeps had.
type listFails struct{ store.LocationIndex }

func (listFails) ListErr(string) ([]store.LocationEntry, error) { return nil, ecerrors.ErrStorage }
func (listFails) List(string) []store.LocationEntry             { return nil }

// TestG5_ASweepThatCouldNotListRevokesNothingAndSaysSo: G-5. Exclude and
// unassign-all sweep the peer's role-derived prefix. A listing the store
// could not complete answered "nothing under it", so the sweep revoked
// nothing and the operation answered 200. It must be an error.
func TestG5_ASweepThatCouldNotListRevokesNothingAndSaysSo(t *testing.T) {
	hctx, peer, c := roleMarkerFixture(t)
	bindRoleDerivedToken(t, hctx, c, peer, 100)
	hctx.LocationIndex = listFails{hctx.LocationIndex}
	got, err := sweepRoleDerivedTokens(hctx, c, peer)
	if !errors.Is(err, ecerrors.ErrStorage) {
		t.Fatalf("sweep over a failed listing = (%d revoked, err %v), want an ErrStorage error", len(got), err)
	}
}
