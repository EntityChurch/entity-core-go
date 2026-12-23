package identity

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/attestation"
	"go.entitychurch.org/entity-core-go/ext/quorum"
)

// TestIdentityVerifyCert_ChainAtTheDepthBound is EXTENSION-ATTESTATION §9.1
// as proposal POST-0.8.3.31-A §3 (X-10′) states it, reached the one way it
// is reached remotely: IDENTITY §3.6 step 5. Q → C1 (controller of K1) →
// C2 (K1's sub-controller K2) → … → C33. The cert Ci closes an
// i-attestation chain: C32 verifies, C33 is chain_to_quorum_not_found.
//
// And the work: §3.6 verifies every link with identity_verify_cert in full,
// which walks and verifies that link's chain again, so read literally a
// chain of N costs 2^N verifications. go took 35 s at N = 18 and never
// finished a 32. Within one top-level verification each link is verified
// once (verifyCertTap counts the verdicts computed): C33's costs at most 33.
func TestIdentityVerifyCert_ChainAtTheDepthBound(t *testing.T) {
	cs, li := store.NewMemoryContentStore(), store.NewMemoryLocationIndex()
	att := attestation.NewHandler()
	att.SetupStore(cs, li, "")
	q := quorum.NewHandler()
	q.SetupStore(cs, li, "")
	q.SetupAttestation(att)
	key := func(i byte) (crypto.Keypair, hash.Hash) {
		var seed [32]byte
		seed[0], seed[1] = 0xd3, i
		kp := crypto.FromSeed(seed)
		id, err := kp.IdentityEntity()
		if err != nil {
			t.Fatal(err)
		}
		cs.Put(id)
		return kp, id.ContentHash
	}
	sign := func(kp crypto.Keypair, id, target hash.Hash) {
		sig, err := types.SignatureData{Target: target, Signer: id, Signature: kp.Sign(target.Bytes())}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		cs.Put(sig)
		li.Set(types.InvariantSignaturePath(string(kp.PeerID()), target), sig.ContentHash)
	}
	fkp, fid := key(0)
	qEnt, err := types.QuorumData{Signers: []hash.Hash{fid}, Threshold: 1}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	cs.Put(qEnt)
	li.Set(quorum.QuorumPath(qEnt.ContentHash), qEnt.ContentHash)

	computed := 0
	verifyCertTap = func(hash.Hash) { computed++ }
	defer func() { verifyCertTap = nil }()

	signerKp, signerID, attesting := fkp, fid, qEnt.ContentHash
	for i := 1; i <= 33; i++ {
		kp, id := key(byte(i))
		c := makeIdentityCert(attesting, id, types.FunctionController, types.ModeInternal)
		ent, err := c.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		cs.Put(ent)
		att.Index().Add(ent.ContentHash, c)
		sign(signerKp, signerID, ent.ContentHash)

		computed = 0
		err = IdentityVerifyCert(cs, li, unwiredPeer, att.Index(), q, ent.ContentHash, c)
		switch {
		case i <= 32 && err != nil:
			t.Fatalf("the %d-attestation chain did not verify: %v; want accepted (§9.1: a chain of at most max_depth 32)", i, err)
		case i == 33 && (err == nil || err.Error() != "chain_to_quorum_not_found"):
			t.Fatalf("the 33-attestation chain answered %v; want chain_to_quorum_not_found (§9.1: MUST NOT raise max_depth above 32)", err)
		}
		if computed > i {
			t.Fatalf("verifying the %d-attestation chain computed %d verdicts; want at most %d (each link once)", i, computed, i)
		}
		signerKp, signerID, attesting = kp, id, id
	}
}
