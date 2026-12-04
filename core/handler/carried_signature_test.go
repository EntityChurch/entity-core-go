package handler

import (
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestCarriedSignaturesBindWithTheirEntity pins core rev 9 S-10 (K-34): a
// signature carried in `included` is bound only when an operation binds the
// entity it is over, and then with it; binding anything else binds nothing; a
// re-carried signature already bound is unchanged. Once bound, the signer's
// revocation is one this peer keeps (go's G-1): its statements count here.
func TestCarriedSignaturesBindWithTheirEntity(t *testing.T) {
	local, _ := crypto.Generate()
	signer, _ := crypto.Generate()
	signerID, _ := signer.IdentityEntity()
	doc, _ := entity.NewEntity("app/doc", cbor.RawMessage{0xa0})
	other, _ := entity.NewEntity("app/other", cbor.RawMessage{0x01})
	raw, _ := ecf.Encode(types.SignatureData{Target: doc.ContentHash, Signer: signerID.ContentHash, Algorithm: crypto.KeyTypeString(signer.KeyType), Signature: signer.Sign(doc.ContentHash.Bytes())})
	sig, _ := entity.NewEntity(types.TypeSignature, cbor.RawMessage(raw))
	slot := types.InvariantSignaturePath(string(signer.PeerID()), doc.ContentHash)

	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(local.PeerID()))
	_, _ = cs.Put(doc)
	_, _ = cs.Put(other)
	hctx := &HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: local.PeerID(),
		CarriedSignatures: map[hash.Hash][]CarriedSignature{doc.ContentHash: {{Path: slot, Signature: sig, Signer: signerID}}}}

	if capability.KeyHasBoundStatements(cs, li, signerID.ContentHash) {
		t.Fatal("precondition: nothing by the signer is bound")
	}
	if _, err := hctx.TreeSet("app/other", other.ContentHash, "put"); err != nil {
		t.Fatal(err)
	}
	if li.Has(slot) || cs.Has(sig.ContentHash) {
		t.Fatal("binding another entity binds no carried signature: carrying persists nothing")
	}
	if _, err := hctx.TreeSet("app/doc", doc.ContentHash, "put"); err != nil {
		t.Fatal(err)
	}
	if h, ok := li.Get(slot); !ok || h != sig.ContentHash {
		t.Fatal("binding the signed entity binds the verified signature carried over it")
	}
	if !capability.KeyHasBoundStatements(cs, li, signerID.ContentHash) {
		t.Error("a key with a bound statement here is one whose revocation this peer keeps (G-1)")
	}
	if _, err := hctx.TreeSet("app/doc-again", doc.ContentHash, "put"); err != nil {
		t.Fatalf("a re-carried signature already bound is unchanged, never an error: %v", err)
	}
}
