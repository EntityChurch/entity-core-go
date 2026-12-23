package identity

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/attestation"
	"go.entitychurch.org/entity-core-go/ext/quorum"
)

// Companion DRAFT 3 §4, IDENTITY authority revocation: a live cert, and a
// revocation from the authorized revoker's hash (the quorum at the root of
// its chain), unsigned → identity_verify_cert passes. Control: signed by the
// quorum (k-of-n) → authority_revoked.
func TestCompanionD3_IdentityAuthorityRevocationCountsOnlyWhenSigned(t *testing.T) {
	cs, li := store.NewMemoryContentStore(), store.NewMemoryLocationIndex()
	att := attestation.NewHandler()
	att.SetupStore(cs, li, "")
	q := quorum.NewHandler()
	q.SetupStore(cs, li, "")
	q.SetupAttestation(att)

	var seed [32]byte
	seed[0] = 0x61
	member := crypto.FromSeed(seed)
	memberID, err := member.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	cs.Put(memberID)
	qEnt, err := types.QuorumData{Signers: []hash.Hash{memberID.ContentHash}, Threshold: 1}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	cs.Put(qEnt)
	li.Set(quorum.QuorumPath(qEnt.ContentHash), qEnt.ContentHash)
	qID := qEnt.ContentHash

	put := func(a types.AttestationData) hash.Hash {
		ent, err := a.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		cs.Put(ent)
		att.Index().Add(ent.ContentHash, a)
		return ent.ContentHash
	}
	signAs := func(kp crypto.Keypair, id entity.Entity, target hash.Hash) {
		sig, err := types.SignatureData{Target: target, Signer: id.ContentHash, Signature: kp.Sign(target.Bytes())}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		cs.Put(sig)
		li.Set(types.InvariantSignaturePath(string(kp.PeerID()), target), sig.ContentHash)
	}
	sign := func(target hash.Hash) { signAs(member, memberID, target) }

	// Top-level controller cert (quorum → controller key), then a
	// sub-controller cert (controller → sub key): the sub cert's authorized
	// revoker is the quorum, which is NOT its attesting party, so its
	// revocation is an authority revocation and not a self-revocation.
	var seed2 [32]byte
	seed2[0] = 0x62
	ctrl := crypto.FromSeed(seed2)
	ck, _ := ctrl.IdentityEntity()
	cs.Put(ck)
	top := makeIdentityCert(qID, ck.ContentHash, types.FunctionController, types.ModePublic)
	hTop := put(top)
	sign(hTop)
	var seed3 [32]byte
	seed3[0] = 0x63
	sub, _ := crypto.FromSeed(seed3).IdentityEntity()
	cert := makeIdentityCert(ck.ContentHash, sub.ContentHash, types.FunctionController, types.ModePublic)
	hCert := put(cert)
	signAs(ctrl, ck, hCert)
	if err := IdentityVerifyCert(cs, li, unwiredPeer, att.Index(), q, hCert, cert); err != nil {
		t.Fatalf("the sub-controller cert does not verify: %v", err)
	}

	props, _ := types.EncodeProperties(struct {
		Kind string `cbor:"kind"`
	}{Kind: types.KindRevocation})
	// The reader is one of the identity's agents: trusts_quorum is the
	// quorum. Companion DRAFT 16 item 56 counts a quorum's revocation only
	// where the reader's own anchor is that quorum; a reader with none does
	// not count it.
	pc, _ := types.IdentityPeerConfigData{TrustsQuorum: qID}.ToEntity()
	cs.Put(pc)
	bindConfiguredPeerConfig(t, cs, li, unwiredPeer, pc)
	rev := types.AttestationData{Attesting: qID, Attested: hCert, Properties: props}
	hRev := put(rev)
	if err := IdentityVerifyCert(cs, li, unwiredPeer, att.Index(), q, hCert, cert); err != nil {
		t.Fatalf("an unsigned revocation from the authorized revoker's hash revoked the cert: %v", err)
	}
	sign(hRev)
	if err := IdentityVerifyCert(cs, li, unwiredPeer, att.Index(), q, hCert, cert); err == nil || err.Error() != "authority_revoked" {
		t.Fatalf("control: the quorum-signed revocation → %v, want authority_revoked", err)
	}
	_ = entity.Entity{}
}
