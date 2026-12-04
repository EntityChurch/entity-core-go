package tree

import (
	"context"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestTreePutAtASignaturePointerHasNoWriteRule pins post-0.8.3.30 C DRAFT 2
// items 1 and 6: a write under system/signature/ is governed by capability
// like any other path. For a caller whose capability covers the pointer, a
// junk signature, another signer's signature, a non-signature entity, a
// relabel, and a second genuine signature over one held there are each 200
// and bound at the path named, never relocated. What sits at a pointer is
// judged by the reader (§3.5's read recipe), not refused by the tree.
func TestTreePutAtASignaturePointerHasNoWriteRule(t *testing.T) {
	h, cs, li, pid := setup(t)
	signer, _ := crypto.Generate()
	signerID, _ := signer.IdentityEntity()
	other, _ := crypto.Generate()
	otherID, _ := other.IdentityEntity()
	cs.Put(signerID)
	cs.Put(otherID)
	target := makeEntity(t, "test/doc", "signed")
	cs.Put(target)

	sig := func(id entity.Entity, alg string, bytes []byte) entity.Entity {
		e, err := types.SignatureData{Target: target.ContentHash, Signer: id.ContentHash, Signature: bytes}.ToEntity()
		if alg != "" {
			// A leftover `algorithm` member (C DRAFT 3 item 7a).
			var raw []byte
			raw, err = ecf.Encode(map[string]any{"target": target.ContentHash, "signer": id.ContentHash, "signature": bytes, "algorithm": alg})
			if err == nil {
				e, err = entity.NewEntity(types.TypeSignature, raw)
			}
		}
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	pointer := types.InvariantSignaturePath(string(signer.PeerID()), target.ContentHash)
	put := func(name string, e entity.Entity) {
		t.Helper()
		raw, _ := ecf.Encode(e)
		reqEnt, err := types.PutRequestData{Entity: cbor.RawMessage(raw)}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		resp, err := h.Handle(context.Background(), makeRequest(cs, li, pid, "system/tree", "put", reqEnt,
			&types.ResourceTarget{Targets: []string{pointer}}))
		if err != nil {
			t.Fatal(err)
		}
		if resp.Status != 200 {
			ed, _ := types.ErrorDataFromEntity(resp.Result)
			t.Fatalf("%s: got %d/%q, want 200 (no write rule)", name, resp.Status, ed.Code)
		}
		if got, ok := li.Get(pointer); !ok || got != e.ContentHash {
			t.Fatalf("%s: not bound at the path the request named", name)
		}
	}

	put("the signer's genuine signature", sig(signerID, "ed25519", signer.Sign(target.ContentHash.Bytes())))
	put("a junk signature", sig(signerID, "ed25519", make([]byte, 64)))
	put("another signer's signature", sig(otherID, "ed25519", other.Sign(target.ContentHash.Bytes())))
	put("a non-signature entity", target)
	put("the genuine bytes with algorithm absent", sig(signerID, "", signer.Sign(target.ContentHash.Bytes())))
	if _, bound := li.Get(types.InvariantSignaturePath(string(other.PeerID()), target.ContentHash)); bound {
		t.Fatal("a write was relocated to its own signer's pointer")
	}
}
