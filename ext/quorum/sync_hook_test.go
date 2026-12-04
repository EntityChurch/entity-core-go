package quorum

import (
	"encoding/hex"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// signer wraps a keypair with its identity entity for K-of-N tests.
type signer struct {
	kp     crypto.Keypair
	idHash hash.Hash
	idEnt  entity.Entity
}

func newSigner(t *testing.T, seedByte byte) signer {
	t.Helper()
	var seed [32]byte
	for i := range seed {
		seed[i] = seedByte
	}
	kp := crypto.FromSeed(seed)
	idEnt, err := kp.IdentityEntity()
	if err != nil {
		t.Fatalf("identity entity: %v", err)
	}
	return signer{kp: kp, idHash: idEnt.ContentHash, idEnt: idEnt}
}

// bindIdentity stores the signer's system/peer entity in the content
// store so VerifySpecificSigner can resolve it.
func (f *fixture) bindIdentity(t *testing.T, s signer) {
	t.Helper()
	if _, err := f.cs.Put(s.idEnt); err != nil {
		t.Fatalf("cs.Put identity: %v", err)
	}
}

// signTargetAt produces a signature entity for target signed by s, and binds
// it at the V7 invariant pointer path /{s.peer_id}/system/signature/{target_hex}.
func (f *fixture) signTargetAt(t *testing.T, s signer, target hash.Hash) {
	t.Helper()
	sigBytes := s.kp.Sign(target.Bytes())
	sigData := types.SignatureData{
		Target: target,
		Signer: s.idHash,

		Signature: sigBytes,
	}
	ent, err := sigData.ToEntity()
	if err != nil {
		t.Fatalf("signature encode: %v", err)
	}
	if _, err := f.cs.Put(ent); err != nil {
		t.Fatalf("cs.Put sig: %v", err)
	}
	idData, _ := types.PeerDataFromEntity(s.idEnt)
	idPID := crypto.PeerIDFromEd25519PublicKey(idData.PublicKey) // v7.65 §1.5
	path := "/" + string(idPID) + "/system/signature/" + hex.EncodeToString(target.Bytes())
	f.li.Set(path, ent.ContentHash)
}
