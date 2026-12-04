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
	// The same signature bytes with `algorithm` omitted: before
	// PROPOSAL-POST-0.8.3.30-A this was a second entity that verified and so
	// exercised the held-slot arm. It is F174's relabel, and it no longer
	// verifies at the slot. Under Ed25519 no second genuine signature exists
	// (the scheme is deterministic), so nothing else can verify at the pointer.
	goodNoAlg := sig(signer, signerID, "", signer.Sign(target.ContentHash.Bytes()))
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
	if _, err := hctx.TreeSet(slot, goodNoAlg.ContentHash, "put"); !errors.Is(err, handler.ErrSignatureUnverified) {
		t.Fatalf("a relabel (algorithm omitted) at a held slot: err = %v, want ErrSignatureUnverified (F174)", err)
	}
	if got, _ := li.Get(slot); got != good.ContentHash {
		t.Fatal("the verified binding must still hold the slot")
	}
}

// TestTreePutRefusesJunkSignature_K28: over tree:put the refusal is 400
// signature_path_conflict (DRAFT 2 D-17), for a caller with no capability
// restriction at all.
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
	if resp.Status != 400 || ed.Code != "signature_path_conflict" {
		t.Fatalf("got %d/%q, want 400/signature_path_conflict", resp.Status, ed.Code)
	}
	if _, bound := li.Get(slot); bound {
		t.Fatal("the junk signature was bound")
	}
}

// TestTreePutSignatureSlotD17 pins post-0.8.3.29 DRAFT 2 D-17 over tree:put,
// each refused input beside the admitted one that differs from it in one
// fact: a stranger's verifying signature at another signer's slot is 400
// signature_path_conflict and the same signature at the stranger's own slot is
// 200; a signature over t′ at t's slot is 400; a slot already holding a
// different verifying signature is 400. After every refusal the path the
// request named holds nothing new — the write is never relocated.
func TestTreePutSignatureSlotD17(t *testing.T) {
	h, cs, li, pid := setup(t)
	owner, _ := crypto.Generate()
	ownerID, _ := owner.IdentityEntity()
	stranger, _ := crypto.Generate()
	strangerID, _ := stranger.IdentityEntity()
	cs.Put(ownerID)
	cs.Put(strangerID)
	target := makeEntity(t, "test/doc", "signed")
	other := makeEntity(t, "test/doc", "a different document")
	cs.Put(target)
	cs.Put(other)

	sigOver := func(kp crypto.Keypair, id entity.Entity, over hash.Hash, alg string) entity.Entity {
		e, err := types.SignatureData{Target: over, Signer: id.ContentHash, Algorithm: alg, Signature: kp.Sign(over.Bytes())}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	put := func(slot string, e entity.Entity) (int, string) {
		t.Helper()
		raw, _ := ecf.Encode(e)
		reqEnt, err := types.PutRequestData{Entity: cbor.RawMessage(raw)}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		resp, err := h.Handle(context.Background(), makeRequest(cs, li, pid, "system/tree", "put", reqEnt,
			&types.ResourceTarget{Targets: []string{slot}}))
		if err != nil {
			t.Fatal(err)
		}
		if resp.Status == 200 {
			return 200, ""
		}
		ed, _ := types.ErrorDataFromEntity(resp.Result)
		return int(resp.Status), ed.Code
	}
	refused := func(name, slot string, e entity.Entity) {
		t.Helper()
		before, hadBefore := li.Get(slot)
		if st, code := put(slot, e); st != 400 || code != "signature_path_conflict" {
			t.Errorf("%s: got %d/%q, want 400/signature_path_conflict", name, st, code)
		}
		after, hasAfter := li.Get(slot)
		if hasAfter != hadBefore || after != before {
			t.Errorf("%s: the refused write changed the named path", name)
		}
	}

	ownerSlot := types.InvariantSignaturePath(string(owner.PeerID()), target.ContentHash)
	strangerSlot := types.InvariantSignaturePath(string(stranger.PeerID()), target.ContentHash)
	strangers := sigOver(stranger, strangerID, target.ContentHash, "ed25519")

	// Input 1: the stranger's verifying signature at the owner's slot, then at its own.
	refused("stranger's signature at the owner's slot", ownerSlot, strangers)
	if _, bound := li.Get(types.InvariantSignaturePath(string(stranger.PeerID()), target.ContentHash)); bound {
		t.Fatal("the refused write was relocated to the stranger's own slot")
	}
	if st, code := put(strangerSlot, strangers); st != 200 {
		t.Fatalf("stranger's signature at its own slot: got %d/%q, want 200", st, code)
	}

	// Input 2: a signature over t′ at the slot for t; the same signature at t′'s slot binds.
	overOther := sigOver(owner, ownerID, other.ContentHash, "ed25519")
	refused("a signature over t′ at t's slot", ownerSlot, overOther)
	if st, code := put(types.InvariantSignaturePath(string(owner.PeerID()), other.ContentHash), overOther); st != 200 {
		t.Fatalf("the signature over t′ at t′'s slot: got %d/%q, want 200", st, code)
	}

	// Input 3: the owner's slot holds a verifying signature; a different one is refused.
	if st, code := put(ownerSlot, sigOver(owner, ownerID, target.ContentHash, "ed25519")); st != 200 {
		t.Fatalf("the owner's signature at its slot: got %d/%q, want 200", st, code)
	}
	refused("a second verifying signature at a held slot", ownerSlot, sigOver(owner, ownerID, target.ContentHash, ""))
}
