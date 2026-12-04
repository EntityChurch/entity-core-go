package protocol

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestIngestSignatureVerifiedBeforeBinding_H11 pins H-11 (go
// ROUTING-2026-10-06-d §3.2). IngestEnvelopeSignatures bound every included
// system/signature at /{signer}/system/signature/{target} without verifying
// it, first writer wins. Readers verify, so nothing was forged — but a junk
// signature planted first SUPPRESSED the genuine one: it then hit
// signature_path_conflict, and every read of that signer's signature on that
// target failed.
func TestIngestSignatureVerifiedBeforeBinding_H11(t *testing.T) {
	victimKP, _ := crypto.Generate()
	victimID, _ := victimKP.IdentityEntity()
	target := hash.Hash{Digest: [64]byte{0x42}}
	path := types.InvariantSignaturePath(string(victimKP.PeerID()), target)

	sig := func(sigBytes []byte) entity.Entity {
		e, err := types.SignatureData{Target: target, Signer: victimID.ContentHash, Algorithm: "ed25519", Signature: sigBytes}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	genuine := sig(victimKP.Sign(target.Bytes()))
	junk := sig(make([]byte, 64))

	ingest := func(cs store.ContentStore, li store.LocationIndex, s entity.Entity) error {
		return IngestEnvelopeSignatures(cs, li, map[hash.Hash]entity.Entity{
			victimID.ContentHash: victimID,
			s.ContentHash:        s,
		}, hash.Hash{})
	}

	t.Run("junk first, then genuine: junk is not bound and genuine lands", func(t *testing.T) {
		cs, li := store.NewMemoryContentStore(), store.NewMemoryLocationIndex()
		if err := ingest(cs, li, junk); err != nil {
			t.Fatalf("junk ingest: %v", err)
		}
		if _, bound := li.Get(path); bound {
			t.Fatal("a signature that does not verify was bound at the signer's slot")
		}
		if err := ingest(cs, li, genuine); err != nil {
			t.Fatalf("genuine ingest after junk: %v (the squat succeeded)", err)
		}
		if got, _ := li.Get(path); got != genuine.ContentHash {
			t.Fatal("genuine signature not bound")
		}
	})

	t.Run("a slot squatted before the fix is reclaimed by a verifying signature", func(t *testing.T) {
		cs, li := store.NewMemoryContentStore(), store.NewMemoryLocationIndex()
		cs.Put(junk)
		li.Set(path, junk.ContentHash)
		if err := ingest(cs, li, genuine); err != nil {
			t.Fatalf("genuine ingest over a squatted slot: %v", err)
		}
		if got, _ := li.Get(path); got != genuine.ContentHash {
			t.Fatal("verified signature did not replace the squatter")
		}
	})

	t.Run("a verified binding is never displaced", func(t *testing.T) {
		cs, li := store.NewMemoryContentStore(), store.NewMemoryLocationIndex()
		if err := ingest(cs, li, genuine); err != nil {
			t.Fatal(err)
		}
		if err := ingest(cs, li, junk); err != nil {
			t.Fatalf("junk after genuine: %v", err)
		}
		if got, _ := li.Get(path); got != genuine.ContentHash {
			t.Fatal("junk displaced a verified signature")
		}
	})
}
