package attestation

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// The post-0.8.3.30 C extension companion DRAFT 3, §4: liveness counts only
// verified statements (item 15), and the chain walk is existential (item 16).
// Each row sits beside its control. Planted-defect check, run by hand
// against each: make Policy.admissible return true unconditionally → every
// "does not kill / does not revive / existential" row goes red.

// Unsigned supersession does not kill.
func TestCompanionD3_UnsignedSupersessionDoesNotKill(t *testing.T) {
	f := newFixture()
	attesting, target := makeFakeHash(0x10), makeFakeHash(0x20)
	a := makeAttestationFor(attesting, target, "k")
	hA := f.putAttestation(t, a)

	b := makeAttestationFor(attesting, target, "k")
	b.Supersedes = &hA
	hB := f.putUnsigned(t, b)
	if !IsAttestationLive(f.cs, f.li, f.ix, hA, a, 0) {
		t.Fatal("an unsigned entity naming supersedes: A killed A")
	}
	// Control: B signed by A's attesting kills A.
	f.sign(t, hB, attesting)
	if IsAttestationLive(f.cs, f.li, f.ix, hA, a, 0) {
		t.Fatal("control: B signed by A's attesting did not supersede A")
	}
}

// Foreign supersession does not kill: B with supersedes: A, correctly signed
// by a party other than A's attesting.
func TestCompanionD3_ForeignSupersessionDoesNotKill(t *testing.T) {
	f := newFixture()
	attesting, stranger, target := makeFakeHash(0x10), makeFakeHash(0x11), makeFakeHash(0x20)
	a := makeAttestationFor(attesting, target, "k")
	hA := f.putAttestation(t, a)

	b := makeAttestationFor(stranger, target, "k")
	b.Supersedes = &hA
	f.putAttestation(t, b) // signed by stranger, its own attesting
	if !IsAttestationLive(f.cs, f.li, f.ix, hA, a, 0) {
		t.Fatal("a successor signed by a party other than A's attesting killed A")
	}
}

// Unsigned self-revocation does not revive: A0 superseded by A1; an unsigned
// revocation of A1 naming A1's attesting leaves A1 live and A0 dead.
func TestCompanionD3_UnsignedSelfRevocationDoesNotRevive(t *testing.T) {
	f := newFixture()
	attesting, target := makeFakeHash(0x10), makeFakeHash(0x20)
	a0 := makeAttestationFor(attesting, target, "k")
	hA0 := f.putAttestation(t, a0)
	a1 := makeAttestationFor(attesting, target, "k")
	a1.Supersedes = &hA0
	hA1 := f.putAttestation(t, a1)

	rev := makeAttestationFor(attesting, hA1, types.KindRevocation)
	hRev := f.putUnsigned(t, rev)
	if !IsAttestationLive(f.cs, f.li, f.ix, hA1, a1, 0) {
		t.Fatal("an unsigned self-revocation killed A1")
	}
	if IsAttestationLive(f.cs, f.li, f.ix, hA0, a0, 0) {
		t.Fatal("an unsigned self-revocation of A1 revived the rotated-away A0")
	}
	// Control: the revocation signed by A1's attesting → A1 dead, A0 live.
	f.sign(t, hRev, attesting)
	if IsAttestationLive(f.cs, f.li, f.ix, hA1, a1, 0) {
		t.Fatal("control: a signed self-revocation did not kill A1")
	}
	if !IsAttestationLive(f.cs, f.li, f.ix, hA0, a0, 0) {
		t.Fatal("control: predecessor revival did not bring A0 back")
	}
}

// A self-revocation signed by someone else, naming A's attesting in the
// field, does not count: the field decides nothing on its own.
func TestCompanionD3_RevocationFieldAloneDecidesNothing(t *testing.T) {
	f := newFixture()
	attesting, stranger, target := makeFakeHash(0x10), makeFakeHash(0x11), makeFakeHash(0x20)
	a := makeAttestationFor(attesting, target, "k")
	hA := f.putAttestation(t, a)
	rev := makeAttestationFor(attesting, hA, types.KindRevocation)
	hRev := f.putUnsigned(t, rev)
	f.sign(t, hRev, stranger)
	if !IsAttestationLive(f.cs, f.li, f.ix, hA, a, 0) {
		t.Fatal("a revocation naming A's attesting but signed by a stranger killed A")
	}
}

// The walk is existential: a controller's genuine chain to the root, and a
// correctly signed attestation about the controller by an unrelated key
// with a LOWER content_hash → the walk returns the genuine chain. Control:
// the genuine link removed → no chain.
func TestCompanionD3_WalkIsExistential(t *testing.T) {
	root := makeFakeHash(0x01)
	terminate := func(ref AttestationRef) bool { return ref.Data.Attesting == root }
	for i := byte(0x40); i < 0x80; i++ {
		f := newFixture()
		controller, device := makeFakeHash(0x02), makeFakeHash(0x03)
		genuine := makeAttestationFor(root, controller, "cert")
		hGenuine := f.putAttestation(t, genuine)
		leaf := makeAttestationFor(controller, device, "cert")
		hLeaf := f.putAttestation(t, leaf)
		// An unrelated party's correctly signed attestation about the
		// controller; try seeds until its hash sorts below the genuine one.
		decoy := makeAttestationFor(makeFakeHash(i), controller, "cert")
		ent, _ := decoy.ToEntity()
		if !hashLess(ent.ContentHash, hGenuine) {
			continue
		}
		f.putAttestation(t, decoy)

		find := DefaultFindAuthorizing(f.cs, f.li, f.ix, 0)
		chain, ok := WalkAttestingChain(hLeaf, leaf, terminate, find, 0)
		if !ok || len(chain) != 2 || chain[1].Hash != hGenuine {
			t.Fatalf("walk with a lower-hash decoy: ok=%v chain=%v, want leaf → genuine", ok, chain)
		}
		// Control: genuine link's signature removed → no chain.
		f.li.Remove(types.InvariantSignaturePath(string(testParty(0x01).kp.PeerID()), hGenuine))
		if _, ok := WalkAttestingChain(hLeaf, leaf, terminate, DefaultFindAuthorizing(f.cs, f.li, f.ix, 0), 0); ok {
			t.Fatal("control: the walk terminated with the genuine link unsigned")
		}
		return
	}
	t.Fatal("no decoy seed sorted below the genuine link")
}

// A consumer's Policy narrows, never widens: an Admissible that admits
// everything does not make an unsigned successor count.
func TestCompanionD3_PolicyNarrowsNeverWidens(t *testing.T) {
	f := newFixture()
	attesting, target := makeFakeHash(0x10), makeFakeHash(0x20)
	a := makeAttestationFor(attesting, target, "k")
	hA := f.putAttestation(t, a)
	b := makeAttestationFor(attesting, target, "k")
	b.Supersedes = &hA
	f.putUnsigned(t, b)
	all := Policy{Admissible: func(AttestationRef) bool { return true }}
	if !IsAttestationLiveWith(f.cs, f.li, f.ix, hA, a, 0, all) {
		t.Fatal("a permissive Admissible widened the default and let an unsigned successor kill A")
	}
	none := Policy{Admissible: func(AttestationRef) bool { return false }}
	_ = hash.Hash{}
	if got := DefaultFindAuthorizingWith(f.cs, f.li, f.ix, 0, none)(target); len(got) != 0 {
		t.Fatalf("a refusing Admissible did not narrow: %d candidates", len(got))
	}
}
