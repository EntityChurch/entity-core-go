package capability

import (
	"errors"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestF14c_AnEntryThatReturnsIsJudgedByAFreshNaming is core -F Amendment 6
// row F-14 (c) (§15.6, F18), in process: R holds T1; a handler grant is
// stored minted under T1; T1's record is dropped; the grant's bound entity is
// not held. The first naming does not include T1 and reports itself
// incomplete. The bytes are restored and the naming runs again: it includes
// T1 and is complete, and after T1's revoke the handler's next access under
// its grant (CheckParentLink, the minted_under reader) is refused. Control:
// revoking what the first naming named (nothing) leaves the handler acting.
func TestF14c_AnEntryThatReturnsIsJudgedByAFreshNaming(t *testing.T) {
	local, _ := crypto.Generate()
	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(local.PeerID()))
	gid, _ := local.IdentityEntity()
	r, _ := crypto.Generate()
	rid, _ := r.IdentityEntity()
	now := FreshnessNow()
	grants := []types.GrantEntry{{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}, Resources: types.CapabilityScope{Include: []string{"/*/*"}}, Operations: types.CapabilityScope{Include: []string{"get"}}}}
	t1, err := types.CapabilityTokenData{Grants: grants, Granter: types.SingleSigGranter(gid.ContentHash), Grantee: rid.ContentHash, CreatedAt: now}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if err := RecordIssuance(cs, li.Set, t1); err != nil {
		t.Fatal(err)
	}
	t1h := t1.ContentHash
	grant, err := types.CapabilityTokenData{Grants: grants, Granter: types.SingleSigGranter(gid.ContentHash), Grantee: gid.ContentHash, CreatedAt: now, MintedUnder: &t1h}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	// Bound, and its bytes not held.
	if err := li.Set(CapabilityGrantsRoot+"/app/f14c", grant.ContentHash); err != nil {
		t.Fatal(err)
	}
	if _, _, err := li.Remove(IssuancePathFor(t1h)); err != nil {
		t.Fatal(err)
	}

	first, err := IssuedRootsFor(cs, li, rid.ContentHash)
	if len(first) != 0 {
		t.Fatalf("first naming: named %v, want nothing (T1's record is dropped and the entry resting on it is not held)", first)
	}
	if !errors.Is(err, ecerrors.ErrStorage) {
		t.Fatalf("first naming: err %v, want it to report itself incomplete (F14, F15)", err)
	}
	// Control: the first naming's result alone is not a complete withdrawal.
	// Its revokes ended nothing, so the handler still acts under T1.
	if err := CheckParentLink(t1h, cs, li); err != nil {
		t.Fatalf("control: after revoking what the first naming named, the handler's grant is refused (%v); nothing was revoked", err)
	}

	// The bytes return.
	if _, err := cs.Put(grant); err != nil {
		t.Fatal(err)
	}
	second, err := IssuedRootsFor(cs, li, rid.ContentHash)
	if err != nil {
		t.Fatalf("second naming, the entry restored: %v, want complete (F18)", err)
	}
	if len(second) != 1 || second[0] != t1h {
		t.Fatalf("second naming: named %v, want [T1]", second)
	}
	marker, _ := types.CapabilityRevocationData{Token: t1h, Reason: "withdrawal", RevokedAt: now}.ToEntity()
	if _, err := cs.Put(marker); err != nil {
		t.Fatal(err)
	}
	if err := li.Set(RevocationPathFor(t1h), marker.ContentHash); err != nil {
		t.Fatal(err)
	}
	if err := CheckParentLink(t1h, cs, li); !errors.Is(err, ecerrors.ErrCapabilityRevoked) {
		t.Fatalf("after the second naming's revoke: the handler's grant read %v, want refused as revoked", err)
	}
}

// TestF14d_ANonMapAtAnAuthorityHomeIsUnjudged is core -F Amendment 6 row
// F-14 (d) (§15.3): R holds T1, recorded; an entity whose data is a text
// string is bound at a policy path. The naming includes T1 and reports itself
// incomplete. Before §15.3 go read such an entity as naming no root, and the
// naming stayed complete.
func TestF14d_ANonMapAtAnAuthorityHomeIsUnjudged(t *testing.T) {
	local, _ := crypto.Generate()
	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(local.PeerID()))
	gid, _ := local.IdentityEntity()
	r, _ := crypto.Generate()
	rid, _ := r.IdentityEntity()
	t1, err := types.CapabilityTokenData{Grants: []types.GrantEntry{}, Granter: types.SingleSigGranter(gid.ContentHash), Grantee: rid.ContentHash, CreatedAt: FreshnessNow()}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if err := RecordIssuance(cs, li.Set, t1); err != nil {
		t.Fatal(err)
	}
	raw, err := ecf.Encode("not a map")
	if err != nil {
		t.Fatal(err)
	}
	text, err := entity.NewEntity("system/capability/policy-entry", cbor.RawMessage(raw))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.Put(text); err != nil {
		t.Fatal(err)
	}
	if err := li.Set("system/capability/policy/q", text.ContentHash); err != nil {
		t.Fatal(err)
	}
	got, err := IssuedRootsFor(cs, li, rid.ContentHash)
	if len(got) != 1 || got[0] != t1.ContentHash {
		t.Fatalf("named %v, want [T1]", got)
	}
	if !errors.Is(err, ecerrors.ErrStorage) {
		t.Fatalf("an entity whose data is a text string at a policy path: err %v, want the naming incomplete (-F §15.3)", err)
	}
	// Control: removed, the naming is complete.
	if _, _, err := li.Remove("system/capability/policy/q"); err != nil {
		t.Fatal(err)
	}
	if _, err := IssuedRootsFor(cs, li, rid.ContentHash); err != nil {
		t.Fatalf("control, the entity removed: %v, want complete", err)
	}
}
