package capability

import (
	"encoding/hex"
	"errors"
	"testing"

	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestRule3ReadsEveryMintedUnderHop is core §6.2 "Mints at a caller's
// request" rule 3 at stored authority two own-behalf hops down (keystone
// -21-f F371; arch -21-f §4, K-21c-1: rule 3's provenance walk is rule 4's
// walk, transitive). A caller holding C registers H1 (G1, minted_under C);
// H1 on its own behalf registers H2 (G2, minted_under G1); H2 registers H3
// (G3, minted_under G2). Dispatch reads a grant's minted_under through
// CheckParentLink. Once C is revoked, or has expired, every grant built
// under it is refused, however many hops down: "Revoking the caller's token
// revokes what it minted".
//
// Red before: CheckParentLink read the named token and its §5.5 chain
// (parent links) only. G1 has no parent, so C was never read and H2 and H3
// kept running on authority their caller had lost.
func TestRule3ReadsEveryMintedUnderHop(t *testing.T) {
	now := FreshnessNow()
	future, past := now+3_600_000, now-3_600_000
	for _, tc := range []struct {
		name string
		exp  *uint64
		mark bool
		want error
	}{
		{"revoked", &future, true, ecerrors.ErrCapabilityRevoked},
		{"expired", &past, false, ecerrors.ErrCapabilityExpired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cs := store.NewMemoryContentStore()
			li := store.NewMemoryLocationIndex()
			put := func(d types.CapabilityTokenData) hash.Hash {
				t.Helper()
				d.Grants, d.Nonce = []types.GrantEntry{}, NewNonce()
				e, err := d.ToEntity()
				if err != nil {
					t.Fatal(err)
				}
				if _, err := cs.Put(e); err != nil {
					t.Fatal(err)
				}
				return e.ContentHash
			}
			c := put(types.CapabilityTokenData{CreatedAt: now - 7_200_000, ExpiresAt: tc.exp})
			g1 := put(types.CapabilityTokenData{CreatedAt: now - 5000, MintedUnder: &c})
			g2 := put(types.CapabilityTokenData{CreatedAt: now - 4000, MintedUnder: &g1})
			// The control: while C holds, every grant reads live. (C
			// expired from the start has no such moment.)
			if tc.mark {
				for name, h := range map[string]hash.Hash{"H1 (reads C)": c, "H2 (reads G1)": g1, "H3 (reads G2)": g2} {
					if err := CheckParentLink(h, cs, li); err != nil {
						t.Fatalf("control: %s refused while C holds: %v", name, err)
					}
				}
				if err := li.Set(RevocationsRoot+"/"+hex.EncodeToString(c.Bytes()), c); err != nil {
					t.Fatal(err)
				}
			}
			for name, h := range map[string]hash.Hash{"H1 (reads C)": c, "H2 (reads G1)": g1, "H3 (reads G2)": g2} {
				if err := CheckParentLink(h, cs, li); !errors.Is(err, tc.want) {
					t.Errorf("%s after C %s: %v, want %v", name, tc.name, err, tc.want)
				}
			}
		})
	}
}

// TestRule3MintedUnderWalkFailsClosed: a minted_under hop the walk cannot
// resolve is refused, never read as live.
func TestRule3MintedUnderWalkFailsClosed(t *testing.T) {
	now := FreshnessNow()
	cs := store.NewMemoryContentStore()
	li := store.NewMemoryLocationIndex()
	var missing hash.Hash
	missing.Digest[0] = 7
	e, err := types.CapabilityTokenData{Grants: []types.GrantEntry{}, CreatedAt: now - 1000, MintedUnder: &missing, Nonce: NewNonce()}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.Put(e); err != nil {
		t.Fatal(err)
	}
	if err := CheckParentLink(e.ContentHash, cs, li); !errors.Is(err, ecerrors.ErrCapabilityRevoked) {
		t.Errorf("a grant whose minted_under does not resolve: %v, want revoked", err)
	}
}
