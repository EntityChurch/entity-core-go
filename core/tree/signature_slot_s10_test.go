package tree

import (
	"context"
	"errors"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestSignatureSlotVerifyBeforeBind_K28 pins core rev 3 S-10 at the choke
// point every handler bind goes through: a V7 §3.5 signature slot binds only a
// signature that verifies for that slot's signer and target; a slot squatted
// by one that does not is reclaimed by one that does; a verified binding is
// never displaced. H-11 closed this for envelope ingest only — tree:put, merge
// and revision checkout bound whatever they were given.
func TestSignatureSlotVerifyBeforeBind_K28(t *testing.T) {
	_, cs, li, pid := setup(t)
	signer, _ := crypto.Generate()
	signerID, _ := signer.IdentityEntity()
	other, _ := crypto.Generate()
	otherID, _ := other.IdentityEntity()
	cs.Put(signerID)
	cs.Put(otherID)
	target := makeEntity(t, "test/doc", "signed")
	cs.Put(target)

	sig := func(kp crypto.Keypair, id entity.Entity, alg string, bytes []byte) entity.Entity {
		e, err := types.SignatureData{Target: target.ContentHash, Signer: id.ContentHash, Algorithm: alg, Signature: bytes}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		cs.Put(e)
		return e
	}
	good := sig(signer, signerID, "ed25519", signer.Sign(target.ContentHash.Bytes()))
	goodNoAlg := sig(signer, signerID, "", signer.Sign(target.ContentHash.Bytes())) // a second, distinct entity that also verifies
	junk := sig(signer, signerID, "ed25519", make([]byte, 64))
	foreign := sig(other, otherID, "ed25519", other.Sign(target.ContentHash.Bytes()))
	slot := types.InvariantSignaturePath(string(signer.PeerID()), target.ContentHash)

	hctx := &handler.HandlerContext{LocalPeerID: pid, Store: cs, LocationIndex: li}
	if _, err := hctx.TreeSet(slot, junk.ContentHash, "put"); !errors.Is(err, handler.ErrSignatureUnverified) {
		t.Fatalf("junk signature: err = %v, want ErrSignatureUnverified", err)
	}
	if _, err := hctx.TreeSet(slot, foreign.ContentHash, "put"); !errors.Is(err, handler.ErrSignatureUnverified) {
		t.Fatalf("another signer's signature at this signer's slot: err = %v, want ErrSignatureUnverified", err)
	}
	if _, err := hctx.TreeSet(slot, target.ContentHash, "put"); !errors.Is(err, handler.ErrSignatureUnverified) {
		t.Fatalf("a non-signature entity at a signature slot: err = %v, want ErrSignatureUnverified", err)
	}
	// A squat that predates the check (written straight to the index) is
	// reclaimed by the genuine signature.
	if err := li.Set(slot, junk.ContentHash); err != nil {
		t.Fatal(err)
	}
	if _, err := hctx.TreeSet(slot, good.ContentHash, "put"); err != nil {
		t.Fatalf("genuine signature must reclaim a squatted slot: %v", err)
	}
	if _, err := hctx.TreeSet(slot, good.ContentHash, "merge"); err != nil {
		t.Fatalf("same-hash re-bind must be a no-op: %v", err)
	}
	if _, err := hctx.TreeSet(slot, goodNoAlg.ContentHash, "put"); !errors.Is(err, handler.ErrSignatureSlotTaken) {
		t.Fatalf("displacing a verified binding: err = %v, want ErrSignatureSlotTaken", err)
	}
	if got, _ := li.Get(slot); got != good.ContentHash {
		t.Fatal("the verified binding must still hold the slot")
	}
}

// TestTreePutRefusesJunkSignature_K28: over tree:put the refusal is 403
// permission_denied, for a caller with no capability restriction at all.
func TestTreePutRefusesJunkSignature_K28(t *testing.T) {
	h, cs, li, pid := setup(t)
	signer, _ := crypto.Generate()
	signerID, _ := signer.IdentityEntity()
	cs.Put(signerID)
	target := hash.Hash{Digest: [64]byte{0x42}}
	junk, _ := types.SignatureData{Target: target, Signer: signerID.ContentHash, Algorithm: "ed25519", Signature: make([]byte, 64)}.ToEntity()
	raw, _ := ecf.Encode(junk)
	reqEnt, err := types.PutRequestData{Entity: cbor.RawMessage(raw)}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	slot := types.InvariantSignaturePath(string(signer.PeerID()), target)
	resp, err := h.Handle(context.Background(), makeRequest(cs, li, pid, "system/tree", "put", reqEnt,
		&types.ResourceTarget{Targets: []string{slot}}))
	if err != nil {
		t.Fatal(err)
	}
	ed, _ := types.ErrorDataFromEntity(resp.Result)
	if resp.Status != 403 || ed.Code != "permission_denied" {
		t.Fatalf("got %d/%q, want 403/permission_denied", resp.Status, ed.Code)
	}
	if _, bound := li.Get(slot); bound {
		t.Fatal("the junk signature was bound")
	}
}
