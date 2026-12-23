package role

import (
	"testing"

	corecap "go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Core -C Amendment 8 §14, row 64 arm (d): ROLE's exclusion sweep, run by a
// sync hook with no caller and no dispatch, is ROLE's, judged against ROLE's
// grant. Under a grant that does not cover revocation markers it writes none:
// the excluded peer's token is not revoked. The control (ROLE's declared
// grant) is TestOnTreeChange_SyncedExclusionRevokesByMarker.
func TestPost084CAm8Row64d_RolesExclusionSweepWritesOnlyWhatItsGrantCovers(t *testing.T) {
	hctx, peerHash, c := roleMarkerFixture(t)
	tok := bindRoleDerivedToken(t, hctx, c, peerHash, 100)
	h := NewHandler()
	h.SetupStore(hctx.Store, hctx.LocationIndex, hctx.LocalPeerID)
	kp, _ := crypto.Generate()
	id, _ := kp.IdentityEntity()
	h.SetupAuthority(kp, id)
	narrow := []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Operations: types.CapabilityScope{Include: []string{"put"}},
		Resources:  types.CapabilityScope{Include: []string{"system/role/*"}},
	}}
	if _, err := peer.InstallHandlerGrant(kp, id, hctx.Store, hctx.LocationIndex, handlerPattern, narrow); err != nil {
		t.Fatal(err)
	}

	excl, err := types.RoleExclusionData{ExcludedBy: makeFakeHash(0x01), ExcludedAt: 500}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hctx.Store.Put(excl); err != nil {
		t.Fatal(err)
	}
	path := ExclusionPath(c, peerHash)
	if err := hctx.LocationIndex.Set(path, excl.ContentHash); err != nil {
		t.Fatal(err)
	}
	res := h.OnTreeChange(store.TreeChangeEvent{
		Path:       "/" + hctx.LocalPeerID.String() + "/" + path,
		Hash:       excl.ContentHash,
		ChangeType: store.ChangeCreated,
	})
	if _, ok := hctx.LocationIndex.Get(corecap.RevocationPathFor(tok.ContentHash)); ok {
		t.Fatal("the sweep bound a revocation marker its grant does not cover: a hook's write is its handler's (core -C Am. 8 §14)")
	}
	if res == nil || res.Status < 500 {
		t.Errorf("a sweep that could not write its markers answered %+v; it must not read as applied (G-5)", res)
	}
}
