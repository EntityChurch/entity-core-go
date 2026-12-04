package handler

import (
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestCarryingPersistsNothingAndAnOperationKeepsWhatItNames pins
// post-0.8.3.30 C DRAFT 2 items 3 and 3a: a verified signature carried in
// `included` is bound by no TreeSet, including the bind of the very entity it
// is over. An operation that relies on it keeps it as its own effect
// (KeepCarriedSignature), for the signer it names and for no other: a second
// carried signature over the same entity, by a fresh key, stays unstored.
func TestCarryingPersistsNothingAndAnOperationKeepsWhatItNames(t *testing.T) {
	local, _ := crypto.Generate()
	carried := func(kp crypto.Keypair, over entity.Entity) (CarriedSignature, entity.Entity) {
		id, _ := kp.IdentityEntity()
		raw, _ := ecf.Encode(types.SignatureData{Target: over.ContentHash, Signer: id.ContentHash, Signature: kp.Sign(over.ContentHash.Bytes())})
		sig, _ := entity.NewEntity(types.TypeSignature, cbor.RawMessage(raw))
		return CarriedSignature{Path: types.InvariantSignaturePath(string(kp.PeerID()), over.ContentHash), Signature: sig, Signer: id}, id
	}
	signer, _ := crypto.Generate()
	fresh, _ := crypto.Generate()
	doc, _ := entity.NewEntity("app/doc", cbor.RawMessage{0xa0})
	named, signerID := carried(signer, doc)
	stranger, _ := carried(fresh, doc)

	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(local.PeerID()))
	_, _ = cs.Put(doc)
	hctx := &HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: local.PeerID(),
		CarriedSignatures: map[hash.Hash][]CarriedSignature{doc.ContentHash: {stranger, named}}}

	if _, err := hctx.TreeSet("app/doc", doc.ContentHash, "put"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []CarriedSignature{named, stranger} {
		if li.Has(c.Path) || cs.Has(c.Signature.ContentHash) || cs.Has(c.Signer.ContentHash) {
			t.Fatal("binding the signed entity stored a carried signature: carrying persists nothing")
		}
	}
	if kept, err := hctx.KeepCarriedSignature(doc.ContentHash, signerID.ContentHash); err != nil || !kept {
		t.Fatalf("the named signer's carried signature: kept=%v err=%v, want kept", kept, err)
	}
	if h, ok := li.Get(named.Path); !ok || h != named.Signature.ContentHash || !cs.Has(signerID.ContentHash) {
		t.Fatal("a kept signature is bound at its pointer with its signer's identity")
	}
	if li.Has(stranger.Path) || cs.Has(stranger.Signature.ContentHash) || cs.Has(stranger.Signer.ContentHash) {
		t.Fatal("keeping one signer's signature stored another's")
	}
	if kept, err := hctx.KeepCarriedSignature(doc.ContentHash, signerID.ContentHash); err != nil || !kept {
		t.Fatalf("keeping it again is unchanged, never an error: kept=%v err=%v", kept, err)
	}
	other, _ := entity.NewEntity("app/other", cbor.RawMessage{0x01})
	if kept, _ := hctx.KeepCarriedSignature(other.ContentHash, signerID.ContentHash); kept {
		t.Fatal("nothing is carried over another entity")
	}
}
