package capability

import (
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// A reader verifies what it finds at a pointer (§3.5's read recipe), and does
// not lean on the write side having refused a non-verifying entity there —
// PROPOSAL-POST-0.8.3.30-C removes that refusal. Each case below is an entity
// a covered write can put at the signer's pointer; only the signer's own
// signature over the target is found.

func readRecipeTarget(t *testing.T) entity.Entity {
	t.Helper()
	raw, _ := cbor.Marshal("read-recipe target")
	e, err := entity.NewEntity("test/target", cbor.RawMessage(raw))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func sigEntity(t *testing.T, d types.SignatureData) entity.Entity {
	t.Helper()
	e, err := d.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestIsSignatureBy(t *testing.T) {
	target := readRecipeTarget(t)
	b, other := newSigner(t), newSigner(t)
	genuine := types.SignatureData{Target: target.ContentHash, Signer: b.identity.ContentHash, Signature: b.kp.Sign(target.ContentHash.Bytes())}

	cases := []struct {
		name string
		mut  func(d types.SignatureData) types.SignatureData
		want bool
	}{
		{"the signer's own signature", func(d types.SignatureData) types.SignatureData { return d }, true},
		{"another signer's signature over the target", func(d types.SignatureData) types.SignatureData {
			return types.SignatureData{Target: d.Target, Signer: other.identity.ContentHash, Signature: other.kp.Sign(d.Target.Bytes())}
		}, false},
		// The fields locate; the math judges (C DRAFT 3 item 2): a relabel of
		// the signer's bytes is the signer's signature.
		{"the signer's bytes relabeled to another signer (F173)", func(d types.SignatureData) types.SignatureData {
			d.Signer = other.identity.ContentHash
			return d
		}, true},
		{"bytes that do not verify", func(d types.SignatureData) types.SignatureData {
			d.Signature = b.kp.Sign([]byte("something else"))
			return d
		}, false},
		{"the signer's bytes relabeled to another target", func(d types.SignatureData) types.SignatureData {
			d.Target = hash.Hash{Algorithm: d.Target.Algorithm}
			return d
		}, true},
		{"the signer's bytes over another target", func(d types.SignatureData) types.SignatureData {
			d.Signature = b.kp.Sign(hash.Hash{Algorithm: d.Target.Algorithm}.Bytes())
			return d
		}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := IsSignatureBy(sigEntity(t, c.mut(genuine)), b.identity, target.ContentHash); got != c.want {
				t.Errorf("IsSignatureBy = %v, want %v", got, c.want)
			}
		})
	}
	if IsSignatureBy(sigEntity(t, genuine), target, target.ContentHash) {
		t.Error("a signer that is not a system/peer verifies nothing")
	}
}

func TestLocalBoundSignatureVerifiesWhatItReads(t *testing.T) {
	target := readRecipeTarget(t)
	local, other := newSigner(t), newSigner(t)
	cs, li := store.NewMemoryContentStore(), store.NewMemoryLocationIndex()
	path := types.LocalSignaturePath(target.ContentHash)

	put := func(e entity.Entity) {
		t.Helper()
		if _, err := cs.Put(e); err != nil {
			t.Fatal(err)
		}
		if err := li.Set(path, e.ContentHash); err != nil {
			t.Fatal(err)
		}
	}

	put(sigEntity(t, types.SignatureData{Target: target.ContentHash, Signer: other.identity.ContentHash, Signature: other.kp.Sign(target.ContentHash.Bytes())}))
	if _, ok := LocalBoundSignature(cs, li, target.ContentHash, local.identity); ok {
		t.Error("another signer's signature at the local pointer was returned as the local peer's")
	}

	own := sigEntity(t, types.SignatureData{Target: target.ContentHash, Signer: local.identity.ContentHash, Signature: local.kp.Sign(target.ContentHash.Bytes())})
	put(own)
	if got, ok := LocalBoundSignature(cs, li, target.ContentHash, local.identity); !ok || got.ContentHash != own.ContentHash {
		t.Error("the local peer's own signature at its pointer was not found")
	}
}
