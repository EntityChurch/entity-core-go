package protocol

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestFindProofRequiresExactlyOne pins core post-0.8.3.25 B C-5 (ruled
// 2026-10-13) at the one function both sides read the proof through: the
// responder's authenticate (401 at step 1) and the initiator's
// VerifySessionHello (the session ends). Two proofs, each well-formed, are
// refused — a verifier that picks one lets the sender choose which is checked.
func TestFindProofRequiresExactlyOne(t *testing.T) {
	proof := func(kp crypto.Keypair) entity.Entity {
		e, err := types.SessionProofData{Role: types.SessionRoleInitiator, PeerID: string(kp.PeerID()), Binding: make([]byte, 32)}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	a, _ := crypto.Generate()
	b, _ := crypto.Generate()
	pa, pb := proof(a), proof(b)
	if _, _, ok := findProof(map[hash.Hash]entity.Entity{pa.ContentHash: pa}); !ok {
		t.Fatal("one proof was not found")
	}
	if _, _, ok := findProof(map[hash.Hash]entity.Entity{pa.ContentHash: pa, pb.ContentHash: pb}); ok {
		t.Fatal("two proofs were accepted (B C-5: exactly one)")
	}
	if _, _, ok := findProof(map[hash.Hash]entity.Entity{}); ok {
		t.Fatal("no proof was accepted")
	}
	// VerifySessionHello reads through findProof: two proofs fail it.
	hello, err := types.SessionHelloData{PeerID: string(a.PeerID())}.ToEntity()
	if err != nil {
		t.Fatalf("hello fixture: %v", err)
	}
	if _, err := VerifySessionHello(entity.NewEnvelope(hello, map[hash.Hash]entity.Entity{pa.ContentHash: pa, pb.ContentHash: pb}), "", "ecs", make([]byte, 32)); err == nil {
		t.Fatal("the initiator accepted a first frame carrying two proofs (B C-5: the session ends)")
	}
}
