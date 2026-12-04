package tree

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
)

// TestRevokeNeverOverwritesAMarker (S-7): `revoke` writes a marker only where
// none is bound. RevokeCapability on an already-revoked token returns the
// first marker unchanged.
func TestRevokeNeverOverwritesAMarker(t *testing.T) {
	_, cs, li, pid := setup(t)
	first := hash.Hash{Digest: [64]byte{0x01}}
	second := hash.Hash{Digest: [64]byte{0x02}}
	tok := hash.Hash{Digest: [64]byte{0xAB}}

	a := &handler.HandlerContext{Origin: handler.OriginPeer, LocalPeerID: pid, Store: cs, LocationIndex: li, AuthorHash: first}
	m1, err := a.RevokeCapability(tok, "first")
	if err != nil {
		t.Fatal(err)
	}
	b := &handler.HandlerContext{Origin: handler.OriginPeer, LocalPeerID: pid, Store: cs, LocationIndex: li, AuthorHash: second}
	m2, err := b.RevokeCapability(tok, "second")
	if err != nil {
		t.Fatal(err)
	}
	if m2.Reason != "first" || m2.RevokedAt != m1.RevokedAt {
		t.Fatalf("second revoke replaced the first marker: %+v", m2)
	}
}
