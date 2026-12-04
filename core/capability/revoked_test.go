package capability

import (
	"encoding/hex"
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// revokedChain builds the K-23 chain A (root) → B → C in a fresh store and
// returns the three token entities plus the RevocationContext a verifier
// would use. The tokens are unsigned: is_revoked reads only parent links,
// storage bindings and markers, never signatures.
func revokedChain(t *testing.T) (a, b, c entity.Entity, rctx RevocationContext, idx *store.MemoryLocationIndex) {
	t.Helper()
	cs := store.NewMemoryContentStore()
	idx = store.NewMemoryLocationIndex()
	mk := func(parent *hash.Hash, createdAt uint64) entity.Entity {
		e, err := types.CapabilityTokenData{
			Grantee:   hash.Hash{Algorithm: 0, Digest: [64]byte{byte(createdAt)}},
			Parent:    parent,
			CreatedAt: createdAt,
		}.ToEntity()
		if err != nil {
			t.Fatalf("ToEntity: %v", err)
		}
		if _, err := cs.Put(e); err != nil {
			t.Fatalf("Put: %v", err)
		}
		return e
	}
	a = mk(nil, 1)
	b = mk(&a.ContentHash, 2)
	c = mk(&b.ContentHash, 3)
	return a, b, c, RevocationContext{ContentStore: cs, LocationIndex: idx}, idx
}

// markRevoked binds a marker where §6.2 `revoke` writes it: at the revoked
// token's OWN hash (ext/capability handleRevoke → RevocationPathFor).
func markRevoked(t *testing.T, idx *store.MemoryLocationIndex, tok entity.Entity) {
	t.Helper()
	if got, want := RevocationPathFor(tok.ContentHash),
		RevocationsRoot+"/"+hex.EncodeToString(tok.ContentHash.Bytes()); got != want {
		t.Fatalf("RevocationPathFor = %q, want %q", got, want)
	}
	if err := idx.Set(RevocationPathFor(tok.ContentHash), hash.Hash{Digest: [64]byte{0xEE}}); err != nil {
		t.Fatalf("Set marker: %v", err)
	}
}

// TestIsRevokedChecksEveryLink_K23 pins core rev-2 S-7: a chain is revoked if
// ANY link is. Before S-7, is_revoked walked to the root and read only the
// root's marker, so revoking an intermediate or leaf token — which is where
// `revoke` writes its marker — changed nothing.
func TestIsRevokedChecksEveryLink_K23(t *testing.T) {
	cases := []struct {
		name    string
		revoke  func(a, b, c entity.Entity) entity.Entity
		revoked bool
	}{
		{"nothing revoked → live", nil, false},
		{"root A revoked → C dead", func(a, _, _ entity.Entity) entity.Entity { return a }, true},
		{"intermediate B revoked → C dead (the fail-open)", func(_, b, _ entity.Entity) entity.Entity { return b }, true},
		{"leaf C itself revoked → C dead", func(_, _, c entity.Entity) entity.Entity { return c }, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, b, c, rctx, idx := revokedChain(t)
			if tc.revoke != nil {
				markRevoked(t, idx, tc.revoke(a, b, c))
			}
			if got := IsRevoked(c, rctx); got != tc.revoked {
				t.Fatalf("IsRevoked(C) = %v, want %v", got, tc.revoked)
			}
		})
	}
}

// TestIsRevokedPathIsAnIndex (core rev 3 S-7): a capability's storage path
// is an index, never evidence. Unbinding or rebinding it neither revokes nor
// un-revokes; only a marker revokes.
func TestIsRevokedPathIsAnIndex(t *testing.T) {
	_, b, c, rctx, idx := revokedChain(t)
	if err := idx.Set("system/capability/grants/b", b.ContentHash); err != nil {
		t.Fatal(err)
	}
	idx.Remove("system/capability/grants/b")
	if IsRevoked(c, rctx) {
		t.Fatal("unbound intermediate path: C must stay live — a path is an index (S-7 rev 3)")
	}
	if err := idx.Set("system/capability/grants/b", c.ContentHash); err != nil {
		t.Fatal(err)
	}
	if IsRevoked(c, rctx) {
		t.Fatal("rebound intermediate path: C must stay live — a renewal never revokes")
	}
	if err := idx.Set(RevocationPathFor(b.ContentHash), hash.Hash{Digest: [64]byte{0xEE}}); err != nil {
		t.Fatal(err)
	}
	if !IsRevoked(c, rctx) {
		t.Fatal("marker on intermediate: C must be revoked")
	}
}

// TestIsRevokedNoTreeFailsClosed: a verifier that cannot read markers must
// not report "not revoked" (a control fails closed on its own configuration).
func TestIsRevokedNoTreeFailsClosed(t *testing.T) {
	_, _, c, rctx, _ := revokedChain(t)
	rctx.LocationIndex = nil
	if !IsRevoked(c, rctx) {
		t.Fatal("no tree: IsRevoked must fail closed")
	}
}
