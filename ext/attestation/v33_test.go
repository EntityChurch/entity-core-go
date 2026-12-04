package attestation

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/types"
)

// TV-A8 as amended by companion DRAFT 3 item 16: an attestation whose
// signature does not verify is not a candidate (null). Before DRAFT 3 the
// substrate was signature-agnostic and returned it.
func TestTV_A8_UnsignedIsNotACandidate(t *testing.T) {
	f := newFixture()
	attesting := makeFakeHash(0x10)
	target := makeFakeHash(0x20)
	f.putUnsigned(t, makeAttestationFor(attesting, target, "test-kind"))

	find := DefaultFindAuthorizing(f.cs, f.li, f.ix, 0)
	if got, ok := firstRef(find(target)); ok {
		t.Fatalf("TV-A8: an unsigned attestation was returned as a candidate: %s", got.Hash)
	}
	// Control: the same attestation signed is the candidate.
	f2 := newFixture()
	hA := f2.putAttestation(t, makeAttestationFor(attesting, target, "test-kind"))
	if got, ok := firstRef(DefaultFindAuthorizing(f2.cs, f2.li, f2.ix, 0)(target)); !ok || got.Hash != hA {
		t.Fatalf("TV-A8 control: signed attestation not returned (got %v, %v)", got.Hash, ok)
	}
}

// TV-A4a (per §3.1): chain of three, all valid → a2 live, a1 dead, a0 dead.
// (Same as TestLiveness_TransitiveSupersession_ChainOfThree; explicit TV
// label for cross-impl matrix mapping.)
func TestTV_A4a_ChainOfThree(t *testing.T) {
	f := newFixture()
	attesting := makeFakeHash(0x10)
	target := makeFakeHash(0x20)

	a0 := makeAttestationFor(attesting, target, "k")
	hA0 := f.putAttestation(t, a0)
	a1 := makeAttestationFor(attesting, target, "k")
	a1.Supersedes = &hA0
	hA1 := f.putAttestation(t, a1)
	a2 := makeAttestationFor(attesting, target, "k")
	a2.Supersedes = &hA1
	hA2 := f.putAttestation(t, a2)

	if !IsAttestationLive(f.cs, f.li, f.ix, hA2, a2, 0) {
		t.Errorf("TV-A4a: a2 expected live")
	}
	if IsAttestationLive(f.cs, f.li, f.ix, hA1, a1, 0) {
		t.Errorf("TV-A4a: a1 expected dead")
	}
	if IsAttestationLive(f.cs, f.li, f.ix, hA0, a0, 0) {
		t.Errorf("TV-A4a: a0 expected dead (transitive)")
	}
}

// TV-A4b (per §3.1): chain of three; a2 expired → a1 live, a0 dead.
func TestTV_A4b_ChainOfThree_TailExpired(t *testing.T) {
	f := newFixture()
	attesting := makeFakeHash(0x10)
	target := makeFakeHash(0x20)

	a0 := makeAttestationFor(attesting, target, "k")
	hA0 := f.putAttestation(t, a0)
	a1 := makeAttestationFor(attesting, target, "k")
	a1.Supersedes = &hA0
	hA1 := f.putAttestation(t, a1)
	a2 := makeExpiredAttestationFor(attesting, target, "k")
	a2.Supersedes = &hA1
	hA2 := f.putAttestation(t, a2)

	if IsAttestationLive(f.cs, f.li, f.ix, hA2, a2, 0) {
		t.Errorf("TV-A4b: a2 expected dead (expired)")
	}
	if !IsAttestationLive(f.cs, f.li, f.ix, hA1, a1, 0) {
		t.Errorf("TV-A4b: a1 expected live (no live descendant)")
	}
	if IsAttestationLive(f.cs, f.li, f.ix, hA0, a0, 0) {
		t.Errorf("TV-A4b: a0 expected dead (a1 is live transitive descendant)")
	}
}

// TV-A4c (per §3.1): a0 → a1; a1 revoked; no a2 → a0 live (predecessor
// revival). Same as TestLiveness_RevocationOfSuccessor_ResurrectsPredecessor.
func TestTV_A4c_PredecessorRevival(t *testing.T) {
	f := newFixture()
	attesting := makeFakeHash(0x10)
	target := makeFakeHash(0x20)

	a0 := makeAttestationFor(attesting, target, "k")
	hA0 := f.putAttestation(t, a0)
	a1 := makeAttestationFor(attesting, target, "k")
	a1.Supersedes = &hA0
	hA1 := f.putAttestation(t, a1)

	rev := makeAttestationFor(attesting, hA1, types.KindRevocation)
	f.putAttestation(t, rev)

	if IsAttestationLive(f.cs, f.li, f.ix, hA1, a1, 0) {
		t.Errorf("TV-A4c: a1 expected dead (self-revoked)")
	}
	if !IsAttestationLive(f.cs, f.li, f.ix, hA0, a0, 0) {
		t.Errorf("TV-A4c: a0 expected live (predecessor revival)")
	}
}

// TV-A4d (per §3.1): a0 → a1 → a2; a1 revoked; a2 valid → a2 live, a1
// dead, a0 dead (via transitive a2). Same as
// TestLiveness_ChainWithRevokedMiddleAndLiveTail.
func TestTV_A4d_RevokedMiddleLiveTail(t *testing.T) {
	f := newFixture()
	attesting := makeFakeHash(0x10)
	target := makeFakeHash(0x20)

	a0 := makeAttestationFor(attesting, target, "k")
	hA0 := f.putAttestation(t, a0)
	a1 := makeAttestationFor(attesting, target, "k")
	a1.Supersedes = &hA0
	hA1 := f.putAttestation(t, a1)
	a2 := makeAttestationFor(attesting, target, "k")
	a2.Supersedes = &hA1
	hA2 := f.putAttestation(t, a2)

	rev := makeAttestationFor(attesting, hA1, types.KindRevocation)
	f.putAttestation(t, rev)

	if !IsAttestationLive(f.cs, f.li, f.ix, hA2, a2, 0) {
		t.Errorf("TV-A4d: a2 expected live")
	}
	if IsAttestationLive(f.cs, f.li, f.ix, hA1, a1, 0) {
		t.Errorf("TV-A4d: a1 expected dead (revoked)")
	}
	if IsAttestationLive(f.cs, f.li, f.ix, hA0, a0, 0) {
		t.Errorf("TV-A4d: a0 expected dead (a2 is live transitive descendant)")
	}
}
