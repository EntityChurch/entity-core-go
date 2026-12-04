package attestation

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Companion DRAFT 11 item 29, entitlement first: a successor or a revocation
// whose attesting is not the party entitled to make it is not a candidate,
// and no verifier runs for it. The answer is the same either way — the
// entitled-party check that follows refuses it too — so this row counts the
// verifier's calls. Running a third party's verifier on a statement it was
// never entitled to make is how an unsigned {attesting: G, supersedes: C}
// re-entered G's own resolution. Red with the entitlement test removed.
func TestCompanionD11_NoVerifierRunsForAnUnentitledStatement(t *testing.T) {
	f := newFixture()
	owner, foreign, target := makeFakeHash(0x10), makeFakeHash(0x11), makeFakeHash(0x20)
	calls := map[hash.Hash]int{}
	if err := f.ix.RegisterAttestingVerifier("count", AttestingVerifier{
		Claims: func(_ context.Context, _ store.ContentStore, _ store.LocationIndex, p hash.Hash) bool {
			return p == owner || p == foreign
		},
		Verify: func(_ context.Context, _ store.ContentStore, _ store.LocationIndex, _ AttestationRef, p hash.Hash, _ uint64) bool {
			calls[p]++
			return false
		},
	}); err != nil {
		t.Fatal(err)
	}
	a := makeAttestationFor(owner, target, "k")
	hA := f.putUnsigned(t, a)
	succ := makeAttestationFor(foreign, target, "k")
	succ.Supersedes = &hA
	f.putUnsigned(t, succ)
	props, _ := types.EncodeProperties(struct {
		Kind string `cbor:"kind"`
	}{Kind: types.KindRevocation})
	f.putUnsigned(t, types.AttestationData{Attesting: foreign, Attested: hA, Properties: props})

	IsAttestationLive(f.cs, f.li, f.ix, hA, a, 0)
	if calls[foreign] != 0 {
		t.Fatalf("the foreign party's verifier ran %d times for statements it was not entitled to make", calls[foreign])
	}
	// Control: the owner's own successor is a candidate, and is verified.
	own := makeAttestationFor(owner, target, "k2")
	own.Supersedes = &hA
	f.putUnsigned(t, own)
	IsAttestationLive(f.cs, f.li, f.ix, hA, a, 0)
	if calls[owner] == 0 {
		t.Fatal("control: the owner's successor was never verified")
	}
}
