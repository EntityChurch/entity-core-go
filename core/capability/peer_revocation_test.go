package capability

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestKeyRevoked_K27 pins core rev 3 S-9's predicate: a bound self-revocation
// revokes whatever the time; a deny entry without `before` refuses
// everything; with `before` it refuses what was created at or before it; an
// unreadable deny entry refuses everything; no tree cannot answer.
func TestKeyRevoked_K27(t *testing.T) {
	cs := store.NewMemoryContentStore()
	li := store.NewMemoryLocationIndex()
	self := hash.Hash{Digest: [64]byte{0x01}}
	denied := hash.Hash{Digest: [64]byte{0x02}}
	before := hash.Hash{Digest: [64]byte{0x03}}
	garbled := hash.Hash{Digest: [64]byte{0x04}}
	clean := hash.Hash{Digest: [64]byte{0x05}}
	u := func(v uint64) *uint64 { return &v }

	_ = li.Set(types.PeerRevocationPath(self), hash.Hash{Digest: [64]byte{0xAA}})
	deny := func(p hash.Hash, b *uint64) {
		e, err := types.PeerDenyData{Peer: p, Before: b}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		cs.Put(e)
		_ = li.Set(types.PeerDenyPath(p), e.ContentHash)
	}
	deny(denied, nil)
	deny(before, u(1000))
	_ = li.Set(types.PeerDenyPath(garbled), hash.Hash{Digest: [64]byte{0xBB}}) // dangling

	for _, tc := range []struct {
		name string
		peer hash.Hash
		at   *uint64
		want bool
	}{
		{"self-revoked, any time", self, u(1), true},
		{"denied without before", denied, u(5000), true},
		{"denied before: created at the bound", before, u(1000), true},
		{"denied before: created earlier", before, u(999), true},
		{"denied before: created later", before, u(1001), false},
		{"denied before: no time given", before, nil, true},
		{"unreadable deny entry", garbled, u(5000), true},
		{"no revocation, no deny", clean, u(5000), false},
	} {
		if got := KeyRevoked(cs, li, nil, tc.peer, tc.at); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
	if !KeyRevoked(cs, nil, nil, clean, nil) {
		t.Error("no tree: KeyRevoked must fail closed")
	}
}

// TestIsRevokedReadsKeys_K27: a chain is revoked when any link's grantee or
// granter key is revoked (S-7's any_key_revoked), judged at the link's
// created_at for a deny entry with `before`.
func TestIsRevokedReadsKeys_K27(t *testing.T) {
	_, b, c, rctx, idx := revokedChain(t)
	if IsRevoked(c, rctx) {
		t.Fatal("control: C must be live")
	}
	bData, _ := types.CapabilityTokenDataFromEntity(b)
	// Deny B's grantee with `before` earlier than B's created_at (2): live.
	early := uint64(1)
	e, _ := types.PeerDenyData{Peer: bData.Grantee, Before: &early}.ToEntity()
	rctx.ContentStore.Put(e)
	_ = idx.Set(types.PeerDenyPath(bData.Grantee), e.ContentHash)
	if IsRevoked(c, rctx) {
		t.Fatal("deny before the link's created_at must not revoke it")
	}
	// Self-revocation of the same key: revoked at every link it holds.
	_ = idx.Set(types.PeerRevocationPath(bData.Grantee), hash.Hash{Digest: [64]byte{0xAA}})
	if !IsRevoked(c, rctx) {
		t.Fatal("a chain with a link held by a self-revoked key must be revoked")
	}
}

// TestKeyEndingBind_S9Rev4: binding a self-revocation, or a deny entry with
// no `before`, ends the key's sessions; a deny with `before` does not (it
// bounds old statements, not the key).
func TestKeyEndingBind_S9Rev4(t *testing.T) {
	cs := store.NewMemoryContentStore()
	peer := hash.Hash{Algorithm: hash.AlgorithmSHA256}
	peer.Digest[0] = 7
	before := uint64(5)
	full, _ := types.PeerDenyData{Peer: peer}.ToEntity()
	partial, _ := types.PeerDenyData{Peer: peer, Before: &before}.ToEntity()
	_, _ = cs.Put(full)
	_, _ = cs.Put(partial)
	if p, ok := KeyEndingBind(cs, types.PeerRevocationPath(peer), "", peer); !ok || p != peer {
		t.Error("a revocation bind must end the key's sessions")
	}
	if _, ok := KeyEndingBind(cs, types.PeerDenyPath(peer), "", full.ContentHash); !ok {
		t.Error("a deny without before must end the key's sessions")
	}
	if _, ok := KeyEndingBind(cs, types.PeerDenyPath(peer), "", partial.ContentHash); ok {
		t.Error("a deny with before must not end the key's sessions")
	}
	if _, ok := KeyEndingBind(cs, "system/tree/x", "", peer); ok {
		t.Error("an unrelated bind ends nothing")
	}
}
