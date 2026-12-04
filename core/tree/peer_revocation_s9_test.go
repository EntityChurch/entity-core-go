package tree

import (
	"errors"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestPeerRevocationBinding_K27 pins S-9's acceptance rule at the choke
// point: the self-revocation set binds only a system/peer/revocation signed
// by the key it revokes (its signature verified at its invariant pointer),
// once, and never removes it.
func TestPeerRevocationBinding_K27(t *testing.T) {
	_, cs, li, pid := setup(t)
	hctx := &handler.HandlerContext{LocalPeerID: pid, Store: cs, LocationIndex: li}
	victim, _ := crypto.Generate()
	victimID, _ := victim.IdentityEntity()
	other, _ := crypto.Generate()
	otherID, _ := other.IdentityEntity()
	cs.Put(victimID)
	cs.Put(otherID)

	rev := func(revokedAt uint64) entity.Entity {
		e, err := types.PeerRevocationData{Peer: victimID.ContentHash, RevokedAt: revokedAt}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		cs.Put(e)
		return e
	}
	signAt := func(kp crypto.Keypair, id entity.Entity, target entity.Entity) {
		s, _ := types.SignatureData{Target: target.ContentHash, Signer: id.ContentHash,
			Algorithm: crypto.KeyTypeString(kp.KeyType), Signature: kp.Sign(target.ContentHash.Bytes())}.ToEntity()
		cs.Put(s)
		if _, err := hctx.TreeSet(types.InvariantSignaturePath(string(kp.PeerID()), target.ContentHash), s.ContentHash, "put"); err != nil {
			t.Fatalf("bind signature: %v", err)
		}
	}
	path := types.PeerRevocationPath(victimID.ContentHash)

	unsigned := rev(1)
	if _, err := hctx.TreeSet(path, unsigned.ContentHash, "put"); !errors.Is(err, handler.ErrPeerRevocationRefused) {
		t.Fatalf("unsigned revocation: err = %v, want refused", err)
	}
	byOther := rev(2)
	signAt(other, otherID, byOther)
	if _, err := hctx.TreeSet(path, byOther.ContentHash, "put"); !errors.Is(err, handler.ErrPeerRevocationRefused) {
		t.Fatalf("revocation signed by another key: err = %v, want refused", err)
	}
	genuine := rev(3)
	signAt(victim, victimID, genuine)
	if _, err := hctx.TreeSet(path, genuine.ContentHash, "put"); err != nil {
		t.Fatalf("the key's own signed revocation must bind: %v", err)
	}
	later := rev(4)
	signAt(victim, victimID, later)
	if _, err := hctx.TreeSet(path, later.ContentHash, "put"); !errors.Is(err, handler.ErrPeerRevocationRefused) {
		t.Fatalf("overwrite: err = %v, want refused (grow-only)", err)
	}
	if _, ok, _ := hctx.TreeRemove(path, "delete"); ok {
		t.Fatal("a self-revocation must never be removed")
	}
	if got, _ := li.Get(path); got != genuine.ContentHash {
		t.Fatal("the first verified revocation must still be bound")
	}
}
