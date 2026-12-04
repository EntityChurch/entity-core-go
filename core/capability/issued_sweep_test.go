package capability

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestSweepIssuanceRecordsDropsOnlyRootsExpiredPastS: -K DRAFT 2 §3.2 "When a
// record ends". A root expired more than S ago loses its record; one inside S,
// one still live, and one with no expires_at keep theirs.
func TestSweepIssuanceRecordsDropsOnlyRootsExpiredPastS(t *testing.T) {
	cs := store.NewMemoryContentStore()
	li := store.NewMemoryLocationIndex()
	const now = uint64(10_000_000)
	s := Skew()
	mint := func(createdAt uint64, exp *uint64) hash.Hash {
		t.Helper()
		e, err := types.CapabilityTokenData{
			Grants: []types.GrantEntry{{
				Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
				Resources:  types.CapabilityScope{Include: []string{"*"}},
				Operations: types.CapabilityScope{Include: []string{"get"}},
			}},
			Granter:   types.SingleSigGranter(hash.Hash{Algorithm: 0, Digest: [64]byte{2}}),
			Grantee:   hash.Hash{Algorithm: 0, Digest: [64]byte{1}},
			CreatedAt: createdAt,
			ExpiresAt: exp,
		}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		if err := RecordIssuance(cs, li.Set, e); err != nil {
			t.Fatal(err)
		}
		return e.ContentHash
	}
	u := func(v uint64) *uint64 { return &v }
	expiredPastS := mint(1, u(now-s-1))
	insideS := mint(2, u(now-s))
	live := mint(3, u(now+1000))
	forever := mint(4, nil)

	n, err := SweepIssuanceRecords(cs, li, now)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("dropped %d records, want 1", n)
	}
	if HoldsIssuanceRecord(li, expiredPastS) {
		t.Error("a root expired more than S ago kept its record")
	}
	for name, h := range map[string]hash.Hash{"inside S": insideS, "live": live, "no expires_at": forever} {
		if !HoldsIssuanceRecord(li, h) {
			t.Errorf("a root %s lost its record", name)
		}
	}
}
