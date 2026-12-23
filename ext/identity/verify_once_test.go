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

// verifyOnceFixture is a quorum of one founder, and certs signed by the key
// each one names as attesting.
type verifyOnceFixture struct {
	t    *testing.T
	cs   store.ContentStore
	li   store.LocationIndex
	att  *attestation.Handler
	q    *quorum.Handler
	qID  hash.Hash
	keys map[hash.Hash]crypto.Keypair
}

func newVerifyOnceFixture(t *testing.T, tag byte) *verifyOnceFixture {
	f := &verifyOnceFixture{t: t, cs: store.NewMemoryContentStore(), li: store.NewMemoryLocationIndex(), keys: map[hash.Hash]crypto.Keypair{}}
	f.att = attestation.NewHandler()
	f.att.SetupStore(f.cs, f.li, "")
	f.q = quorum.NewHandler()
	f.q.SetupStore(f.cs, f.li, "")
	f.q.SetupAttestation(f.att)
	founder := f.key(tag, 0)
	qEnt, err := types.QuorumData{Signers: []hash.Hash{founder}, Threshold: 1}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	f.cs.Put(qEnt)
	f.li.Set(quorum.QuorumPath(qEnt.ContentHash), qEnt.ContentHash)
	f.qID = qEnt.ContentHash
	f.keys[f.qID] = f.keys[founder]
	// The reader's anchor is the quorum, so the quorum is every cert's
	// authorized revoker here (companion DRAFT 16 item 56).
	pc, _ := types.IdentityPeerConfigData{TrustsQuorum: f.qID}.ToEntity()
	f.cs.Put(pc)
	bindConfiguredPeerConfig(t, f.cs, f.li, unwiredPeer, pc)
	return f
}

func (f *verifyOnceFixture) key(tag, i byte) hash.Hash {
	var seed [32]byte
	seed[0], seed[1] = tag, i
	kp := crypto.FromSeed(seed)
	id, err := kp.IdentityEntity()
	if err != nil {
		f.t.Fatal(err)
	}
	f.cs.Put(id)
	f.keys[id.ContentHash] = kp
	return id.ContentHash
}

// put binds a and signs it as its attesting party (the founder for the quorum).
func (f *verifyOnceFixture) put(a types.AttestationData) hash.Hash {
	ent, err := a.ToEntity()
	if err != nil {
		f.t.Fatal(err)
	}
	f.cs.Put(ent)
	f.att.Index().Add(ent.ContentHash, a)
	kp := f.keys[a.Attesting]
	signer, _ := kp.IdentityEntity()
	sig, err := types.SignatureData{Target: ent.ContentHash, Signer: signer.ContentHash, Signature: kp.Sign(ent.ContentHash.Bytes())}.ToEntity()
	if err != nil {
		f.t.Fatal(err)
	}
	f.cs.Put(sig)
	f.li.Set(types.InvariantSignaturePath(string(kp.PeerID()), ent.ContentHash), sig.ContentHash)
	return ent.ContentHash
}

func (f *verifyOnceFixture) verify(h hash.Hash, a types.AttestationData) error {
	return IdentityVerifyCert(f.cs, f.li, unwiredPeer, f.att.Index(), f.q, h, a)
}

// Repair set §7.7 rule 2: every link chain[1:] passes steps 1–4 in full,
// step 3 included. Q → K1 → K2 → K3, and the quorum revokes the middle cert
// (K1 → K2). The leaf has no road (chain_to_quorum_not_found, §7.15 rule 1
// folds chain_link_invalid into it); before the
// revocation it verifies. A build that walks once and skips step 3 per link
// keeps this green-then-green, so the second half is the row's teeth. The
// pass comes first, in the same process, so it also shows no verdict is
// kept past one top-level verification.
func TestIdentityVerifyCert_AChainWhoseMiddleLinkIsRevokedFails(t *testing.T) {
	f := newVerifyOnceFixture(t, 0xd7)
	k1, k2, k3 := f.key(0xd7, 1), f.key(0xd7, 2), f.key(0xd7, 3)
	f.put(makeIdentityCert(f.qID, k1, types.FunctionController, types.ModeInternal))
	middle := makeIdentityCert(k1, k2, types.FunctionController, types.ModeInternal)
	hMiddle := f.put(middle)
	leaf := makeIdentityCert(k2, k3, types.FunctionController, types.ModeInternal)
	hLeaf := f.put(leaf)

	if err := f.verify(hLeaf, leaf); err != nil {
		t.Fatalf("Q → K1 → K2 → K3 with nothing revoked: %v, want verified", err)
	}
	f.put(revocationOf(f.qID, hMiddle))
	if err := f.verify(hMiddle, middle); err == nil || err.Error() != "authority_revoked" {
		t.Fatalf("the revoked middle cert itself → %v, want authority_revoked", err)
	}
	err := f.verify(hLeaf, leaf)
	if err == nil || err.Error() != "chain_to_quorum_not_found" {
		t.Fatalf("the leaf whose middle link its anchor revoked → %v, want chain_to_quorum_not_found (repair set §7.7 rule 2: step 3 per link; §7.15 rule 1)", err)
	}
}

// Repair set §7.7 rules 1 and 4, the case arch reasoned from the text and no
// seat had driven. A: K1 → K2 and B: K2 → K1 each authorize the other's
// attesting, and each key has its own road to the quorum (E: Q → K1, C: Q →
// K2). The walk is depth-first in content-hash order, so the keys are chosen
// such that A's walk goes through B (A → B → C) and B's own walk goes back
// through A (B → A → E). Both certs are well-founded and both verify; under
// a recursion that re-walks each link, verifying A re-enters A, and the
// verdict depends on where the loop is cut.
func TestIdentityVerifyCert_AMutualPairVerifies(t *testing.T) {
	for tag := byte(0x10); tag < 0xf0; tag++ {
		f := newVerifyOnceFixture(t, tag)
		k1, k2 := f.key(tag, 1), f.key(tag, 2)
		e := makeIdentityCert(f.qID, k1, types.FunctionController, types.ModeInternal)
		c := makeIdentityCert(f.qID, k2, types.FunctionController, types.ModeInternal)
		a := makeIdentityCert(k1, k2, types.FunctionController, types.ModeInternal)
		b := makeIdentityCert(k2, k1, types.FunctionController, types.ModeInternal)
		hE, hC, hA, hB := f.put(e), f.put(c), f.put(a), f.put(b)
		// A's walk tries K1's authorizers {B, E} in order and B's tries
		// K2's {A, C}: the loop needs B before E and A before C.
		if byK1 := f.att.Index().FindByAttested(k1); len(byK1) != 2 || byK1[0] != hB {
			continue
		}
		if byK2 := f.att.Index().FindByAttested(k2); len(byK2) != 2 || byK2[0] != hA {
			continue
		}
		terminate := IdentityIsQuorumLink(f.cs, f.li)
		find := identityFindAuthorizing(nil, f.cs, f.li, unwiredPeer, f.att.Index(), f.q)
		chainA, _ := attestation.WalkAttestingChain(hA, a, terminate, find, 0)
		chainB, _ := attestation.WalkAttestingChain(hB, b, terminate, find, 0)
		if len(chainA) != 3 || chainA[1].Hash != hB || chainA[2].Hash != hC ||
			len(chainB) != 3 || chainB[1].Hash != hA || chainB[2].Hash != hE {
			t.Fatalf("tag %#x: the walks are not the mutual shape: A %v, B %v", tag, refHashes(chainA), refHashes(chainB))
		}
		if err := f.verify(hA, a); err != nil {
			t.Fatalf("A (outer chain A → B → C reaches the quorum) → %v, want verified (repair set §7.7)", err)
		}
		if err := f.verify(hB, b); err != nil {
			t.Fatalf("B (outer chain B → A → E reaches the quorum) → %v, want verified (repair set §7.7)", err)
		}
		return
	}
	t.Fatal("no tag gave the mutual walk order; the row drove nothing")
}

func refHashes(refs []attestation.AttestationRef) []string {
	out := make([]string, len(refs))
	for i, r := range refs {
		out[i] = r.Hash.String()[:10]
	}
	return out
}
