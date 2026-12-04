package tree

import (
	"context"
	"errors"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestRevocationSetIsGrowOnly_K23 pins core rev 2 S-7's grow-only revocation
// set. Before S-7 a marker survived only while no caller held a broad enough
// `tree` grant: any tree:put delete or overwrite under
// system/capability/revocations/ un-revoked the token, and a merge or revision
// checkout could drop it silently. Now:
//   - tree:put (bind or delete) under the set → 403 permission_denied for
//     EVERY caller, including one with no capability restriction at all;
//   - HandlerContext.TreeSet refuses any operation but `revoke`, except a
//     no-op re-bind to the same hash; TreeRemove refuses every operation.
func TestRevocationSetIsGrowOnly_K23(t *testing.T) {
	h, cs, li, pid := setup(t)

	marker := makeEntity(t, types.TypeCapRevocation, map[string]string{"r": "1"})
	cs.Put(marker)
	tok := hash.Hash{Digest: [64]byte{0xAB}}
	rel := capability.RevocationPathFor(tok)
	abs := "/" + pid.String() + "/" + rel

	hctx := &handler.HandlerContext{LocalPeerID: pid, Store: cs, LocationIndex: li}
	if _, err := hctx.TreeSet(rel, marker.ContentHash, capability.RevokeTreeOperation); err != nil {
		t.Fatalf("revoke must be able to write a marker: %v", err)
	}

	// tree:put — the caller carries no capability, so no grant check runs:
	// the refusal must hold anyway.
	other := makeEntity(t, "test/doc", "x")
	otherRaw, _ := ecf.Encode(other)
	for _, tc := range []struct {
		name   string
		path   string
		entity cbor.RawMessage
	}{
		{"delete relative", rel, nil},
		{"delete absolute", abs, nil},
		{"overwrite", rel, cbor.RawMessage(otherRaw)},
		{"create a new marker by put", capability.RevocationPathFor(hash.Hash{Digest: [64]byte{0xCD}}), cbor.RawMessage(otherRaw)},
	} {
		t.Run("tree:put "+tc.name, func(t *testing.T) {
			reqEnt, err := types.PutRequestData{Entity: tc.entity}.ToEntity()
			if err != nil {
				t.Fatal(err)
			}
			resp, err := h.Handle(context.Background(), makeRequest(cs, li, pid, "system/tree", "put", reqEnt,
				&types.ResourceTarget{Targets: []string{tc.path}}))
			if err != nil {
				t.Fatal(err)
			}
			ed, _ := types.ErrorDataFromEntity(resp.Result)
			if resp.Status != 403 || ed.Code != "permission_denied" {
				t.Fatalf("got %d/%q, want 403/permission_denied", resp.Status, ed.Code)
			}
		})
	}

	// The backstop, for every in-process path (merge, revision, handlers).
	if _, err := hctx.TreeSet(rel, other.ContentHash, "merge"); !errors.Is(err, handler.ErrRevocationMarkerImmutable) {
		t.Fatalf("TreeSet overwrite by merge: err = %v, want ErrRevocationMarkerImmutable", err)
	}
	if _, err := hctx.TreeSet(rel, marker.ContentHash, "merge"); err != nil {
		t.Fatalf("TreeSet same-hash re-bind must be a no-op, got %v", err)
	}
	if _, ok, _ := hctx.TreeRemove(rel, "revert"); ok {
		t.Fatal("TreeRemove of a marker must be refused")
	}
	if got, bound := li.Get(rel); !bound || got != marker.ContentHash {
		t.Fatalf("marker must still be bound to the original after every attempt (bound=%v)", bound)
	}
}

// TestRevokeNeverOverwritesAMarker (core rev 3 S-7): even `revoke` writes a
// marker only where none is bound. RevokeCapability on an already-revoked
// token returns the first marker unchanged — the first revocation, and its
// revoked_by, stand — and a raw revoke-operation overwrite is refused.
func TestRevokeNeverOverwritesAMarker(t *testing.T) {
	_, cs, li, pid := setup(t)
	first := hash.Hash{Digest: [64]byte{0x01}}
	second := hash.Hash{Digest: [64]byte{0x02}}
	tok := hash.Hash{Digest: [64]byte{0xAB}}

	a := &handler.HandlerContext{LocalPeerID: pid, Store: cs, LocationIndex: li, AuthorHash: first}
	m1, err := a.RevokeCapability(tok, "first")
	if err != nil {
		t.Fatal(err)
	}
	b := &handler.HandlerContext{LocalPeerID: pid, Store: cs, LocationIndex: li, AuthorHash: second}
	m2, err := b.RevokeCapability(tok, "second")
	if err != nil {
		t.Fatal(err)
	}
	if m2.RevokedBy != first || m2.Reason != "first" || m2.RevokedAt != m1.RevokedAt {
		t.Fatalf("second revoke replaced the first marker: %+v", m2)
	}
	other := makeEntity(t, types.TypeCapRevocation, map[string]string{"r": "2"})
	cs.Put(other)
	if _, err := b.TreeSet(capability.RevocationPathFor(tok), other.ContentHash, capability.RevokeTreeOperation); !errors.Is(err, handler.ErrRevocationMarkerImmutable) {
		t.Fatalf("revoke-operation overwrite: err = %v, want ErrRevocationMarkerImmutable", err)
	}
}

// TestMarkerExpiresAtIsTheChainsEarliest (core rev 5 S-7): a marker's
// expires_at is the earliest expires_at on the revoked capability's chain,
// because the chain dies when its first link does — not the target's own.
func TestMarkerExpiresAtIsTheChainsEarliest(t *testing.T) {
	_, cs, li, pid := setup(t)
	early, late := uint64(1_000_000), uint64(9_000_000)
	g := hash.Hash{Digest: [64]byte{0x07}}
	parent, err := types.CapabilityTokenData{Granter: types.SingleSigGranter(g), Grantee: g, CreatedAt: 1, ExpiresAt: &early}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	ph := parent.ContentHash
	child, err := types.CapabilityTokenData{Granter: types.SingleSigGranter(g), Grantee: g, Parent: &ph, CreatedAt: 2, ExpiresAt: &late}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	hctx := &handler.HandlerContext{LocalPeerID: pid, Store: cs, LocationIndex: li, AuthorHash: g,
		Included: map[hash.Hash]entity.Entity{parent.ContentHash: parent, child.ContentHash: child}}
	m, err := hctx.RevokeCapability(child.ContentHash, "")
	if err != nil {
		t.Fatal(err)
	}
	if m.ExpiresAt == nil || *m.ExpiresAt != early {
		t.Fatalf("marker expires_at = %v, want the parent's %d (the chain's earliest)", m.ExpiresAt, early)
	}
}
