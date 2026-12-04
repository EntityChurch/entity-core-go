package quorum

import (
	"sync"
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/attestation"
)

// Proposal POST-0.8.3.31-A §4 (T-1b), E8/E9, and its §5 T-1b rows. Fixture
// Q{a} → U1{b} → U2{c}: b is the set U1 put in effect and U2 retired.
//
// E8: case 3 of QUORUM §4.4 judges a statement by an own event E's set only
// when it IS E's successor (a quorum-update naming E in supersedes) or E's
// revocation (naming E in attested). Any other kind whose supersedes names
// an own event is the quorum's current statement: case 5.
//
// E9: the walk reads only quorum-update statements, filtered by kind before
// any verifier runs, on every link.

// stateKind binds a statement of the given kind by attesting about attested,
// carrying supersedes, signed by signedBy, and indexes it.
func (f *fixture) stateKind(t *testing.T, kind string, attesting, attested hash.Hash, supersedes *hash.Hash, signedBy ...signer) attestation.AttestationRef {
	t.Helper()
	props, err := types.EncodeProperties(struct {
		Kind string `cbor:"kind"`
	}{Kind: kind})
	if err != nil {
		t.Fatal(err)
	}
	a := types.AttestationData{Attesting: attesting, Attested: attested, Supersedes: supersedes, Properties: props}
	ent, err := a.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.cs.Put(ent); err != nil {
		t.Fatal(err)
	}
	for _, s := range signedBy {
		f.signTargetAt(t, s, ent.ContentHash)
	}
	f.att.Index().Add(ent.ContentHash, a)
	return attestation.AttestationRef{Hash: ent.ContentHash, Data: a}
}

// t1bChain is Q{a} → U1{b} → U2{c}, the set [c].
func t1bChain(t *testing.T, seed byte) (f *fixture, q hash.Hash, s []signer, u1, u2 hash.Hash) {
	t.Helper()
	f, s = d11(t, seed, seed+1, seed+2)
	q = f.putQuorum(t, []hash.Hash{s[0].idHash}, 1, types.SignerResolutionConcrete)
	u1 = f.publishQuorumUpdate(t, q, []hash.Hash{s[1].idHash}, 1, nil, 0, s[0])
	u2 = f.publishQuorumUpdate(t, q, []hash.Hash{s[2].idHash}, 1, &u1, 0, s[1])
	wantSet(t, f, q, []hash.Hash{s[2].idHash}, "Q{a} → U1{b} → U2{c}")
	return f, q, s, u1, u2
}

// T-1b row 1. Red before E8: ownEventSet took about = supersedes for every
// non-revocation kind, so case 3 judged b's app-kind statement by U1's set
// [b] and it verified as Q's.
func TestT1b_AnAppKindStatementSupersedingAnOwnEventIsJudgedByTheCurrentSet(t *testing.T) {
	for _, kind := range []string{"app/note", "validate-junk"} {
		for _, aboutQ := range []bool{false, true} {
			name := kind + "/about-other"
			if aboutQ {
				name = kind + "/about-Q"
			}
			t.Run(name, func(t *testing.T) {
				f, q, s, u1, _ := t1bChain(t, 0xa1)
				about := func(b byte) hash.Hash {
					if aboutQ {
						return q
					}
					return makeFakeHash(b)
				}
				if ref := f.stateKind(t, kind, q, about(0x5a), &u1, s[1]); f.verifiesAsQuorum(ref, q) {
					t.Fatalf("retired b signs a %q statement with supersedes: U1 → verified as Q; want not Q's (case 5, set [c])", kind)
				}
				wantSet(t, f, q, []hash.Hash{s[2].idHash}, "after b's statement")
				// Control: the current set signs the same shape → Q's (case 5).
				if ref := f.stateKind(t, kind, q, about(0x5b), &u1, s[2]); !f.verifiesAsQuorum(ref, q) {
					t.Fatalf("control: c signs a %q statement with supersedes: U1 → not Q's; want Q's (case 5)", kind)
				}
			})
		}
	}
}

// T-1b row 1, the case-1 half E8 leaves standing: a statement of any kind
// whose supersedes names the quorum's own revocation of its own event is
// still refused by case 1, which precedes case 3.
func TestT1b_ANonUpdateSupersedingAnOwnRevocationIsStillFinal(t *testing.T) {
	f, q, s, _, u2 := t1bChain(t, 0xa5)
	r := f.revoke(t, q, u2, s[2])
	wantSet(t, f, q, []hash.Hash{s[1].idHash}, "c revokes U2")
	if ref := f.stateKind(t, "app/note", q, makeFakeHash(0x5c), &r, s[1]); f.verifiesAsQuorum(ref, q) {
		t.Fatal("a statement superseding Q's own revocation verified; want refused (case 1)")
	}
}

// T-1b rows 2 and 3 are TestRevocationOfAnOwnEventIsJudgedByThatEventsSet
// (revocation_about_test.go), green since G-A1: b revokes U2 with
// supersedes: U1 → refused, the set stays [c]; c revokes U2 with
// supersedes: U1 → counts, the set returns to [b].

// T-1b row 4 (E9): a junk-kind statement naming U1 in supersedes is never
// visited by the walk. The instrument is the verifier's entry (verifyTap),
// not the walk's outcome, and its control is that the same instrument sees
// the walk verify U2. Green before E8: chainWalk.links filters by kind
// before verifiedAs on every link.
func TestT1b_TheWalkNeverVerifiesANonUpdateNamingAnOwnEvent(t *testing.T) {
	f, q, s, u1, u2 := t1bChain(t, 0xa9)
	junkB := f.stateKind(t, "validate-junk", q, q, &u1, s[1])
	junkC := f.stateKind(t, "validate-junk", q, q, &u1, s[2])
	var mu sync.Mutex
	judged := map[hash.Hash]int{}
	f.q.verifyTap = func(h hash.Hash) {
		mu.Lock()
		judged[h]++
		mu.Unlock()
	}
	defer func() { f.q.verifyTap = nil }()

	wantSet(t, f, q, []hash.Hash{s[2].idHash}, "with junk naming U1 bound")
	mu.Lock()
	defer mu.Unlock()
	if judged[u2] == 0 {
		t.Fatal("instrument not wired: the walk judged no U2, so a zero for the junk proves nothing")
	}
	for _, j := range []attestation.AttestationRef{junkB, junkC} {
		if n := judged[j.Hash]; n != 0 {
			t.Fatalf("the walk ran the verifier %d time(s) on a validate-junk statement naming U1; want 0 (E9)", n)
		}
	}
}
