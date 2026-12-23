package capability

import (
	"errors"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestValidityBoundaries_K24 pins core rev 3 S-8's one predicate,
// start < end ∧ start − S ≤ F < end + S, at its three edges (K-24): at a
// declared S, F = end + S − 1 → valid, F = end + S → expired, F = start − S − 1
// → not yet valid, F = start − S → valid; and ttl_ms 0 (start == end) is valid
// at no instant — the CAP-6 property the previous exclusive-bound Expired held,
// kept by the start < end term rather than by the comparison.
func TestValidityBoundaries_K24(t *testing.T) {
	u := func(v uint64) *uint64 { return &v }
	const start, end, s = 1_000_000, 2_000_000, 30_000
	cases := []struct {
		name  string
		start uint64
		end   *uint64
		f     uint64
		want  Validity
	}{
		{"F = end + S − 1 → valid", start, u(end), end + s - 1, Valid},
		{"F = end + S → expired", start, u(end), end + s, PastEnd},
		{"F = start − S − 1 → not yet valid", start, u(end), start - s - 1, NotYetValid},
		{"F = start − S → valid", start, u(end), start - s, Valid},
		{"no end, far future F → valid", start, nil, ^uint64(0) - s, Valid},
		{"ttl_ms 0 at start → never valid", start, u(start), start, PastEnd},
		{"ttl_ms 0 inside the skew → still never valid", start, u(start), start - 1, PastEnd},
		{"end before start → never valid", end, u(start), end, PastEnd},
	}
	for _, tc := range cases {
		if got := ValidityAt(tc.start, tc.end, tc.f, s); got != tc.want {
			t.Errorf("%s: ValidityAt(%d, %v, F=%d, S=%d) = %s, want %s", tc.name, tc.start, tc.end, tc.f, s, got, tc.want)
		}
	}
}

// TestCapabilityValidityStartIsNotBeforeElseCreatedAt: a capability's start
// is not_before when present, else created_at — so a capability created in
// the future beyond S is not yet valid even with no not_before (S-8; before
// it, created_at was read by nothing at verification).
func TestCapabilityValidityStartIsNotBeforeElseCreatedAt(t *testing.T) {
	const f, s = 10_000_000, 30_000
	exp := uint64(f + 3_600_000)
	future := types.CapabilityTokenData{CreatedAt: f + s + 1, ExpiresAt: &exp}
	if got := CapabilityValidity(future, f, s); got != NotYetValid {
		t.Fatalf("created_at past F+S with no not_before: %s, want not yet valid", got)
	}
	nb := uint64(f - 1)
	withNB := types.CapabilityTokenData{CreatedAt: f, NotBefore: &nb, ExpiresAt: &exp}
	if got := CapabilityValidity(withNB, f, s); got != Valid {
		t.Fatalf("not_before governs start when present: %s, want valid", got)
	}
}

// TestCapabilityValidityOrder_E6 is §5.5's order (post-0.8.4 -E E6, -A R9):
// a created_at later than F + S is not yet valid whatever its not_before and
// whatever its interval; then an empty interval is expired whatever its
// start, a future one included; then start − S; then end + S. Mutation: test
// the interval before created_at → the future-dated empty and expired cases
// answer expired.
func TestCapabilityValidityOrder_E6(t *testing.T) {
	const f, s = 10_000_000, 30_000
	u := func(v uint64) *uint64 { return &v }
	cases := []struct {
		name string
		c    types.CapabilityTokenData
		want Validity
	}{
		{"future created_at, past not_before", types.CapabilityTokenData{CreatedAt: f + s + 1, NotBefore: u(f - 1), ExpiresAt: u(f + 3_600_000)}, NotYetValid},
		{"future created_at, expired interval", types.CapabilityTokenData{CreatedAt: f + 3_600_000, NotBefore: u(f - 7_200_000), ExpiresAt: u(f - 3_600_000)}, NotYetValid},
		{"future created_at, empty interval", types.CapabilityTokenData{CreatedAt: f + 3_600_000, ExpiresAt: u(f + 1_800_000)}, NotYetValid},
		{"empty interval starting in the future", types.CapabilityTokenData{CreatedAt: f, NotBefore: u(f + 3_600_000), ExpiresAt: u(f + 1_800_000)}, PastEnd},
		{"start ahead of F + S", types.CapabilityTokenData{CreatedAt: f, NotBefore: u(f + s + 1), ExpiresAt: u(f + 3_600_000)}, NotYetValid},
		{"at end + S", types.CapabilityTokenData{CreatedAt: f - 7_200_000, ExpiresAt: u(f - s)}, PastEnd},
	}
	for _, tc := range cases {
		if got := CapabilityValidity(tc.c, f, s); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
}

func TestSetSkewRefusesAboveSMax(t *testing.T) {
	if err := SetSkew(MaxSkewMs + 1); err == nil {
		t.Fatal("S above S_MAX must be refused")
	}
	if Skew() != DefaultSkewMs {
		t.Fatalf("a refused SetSkew changed S to %d", Skew())
	}
}

// TestVerifyChainExpiryCodes: an expired link and a future-dated link surface
// their own sentinels (403 capability_expired / capability_not_yet_valid,
// S-6), still wrapped with ErrCapabilityDenied so every deny site denies.
func TestVerifyChainExpiryCodes(t *testing.T) {
	now := uint64(time.Now().UnixMilli())
	for _, tc := range []struct {
		name      string
		createdAt uint64
		expiresAt uint64
		want      error
	}{
		{"expired past S", now - 7_200_000, now - 2*MaxSkewMs, ecerrors.ErrCapabilityExpired},
		{"future-dated past S", now + 2*MaxSkewMs, now + 7_200_000, ecerrors.ErrCapabilityNotYetValid},
	} {
		capEnt, included, local := signedRootCap(t, tc.createdAt, tc.expiresAt)
		err := VerifyChain(capEnt, included, local)
		if !errors.Is(err, tc.want) || !errors.Is(err, ecerrors.ErrCapabilityDenied) {
			t.Errorf("%s: err = %v, want %v wrapped with ErrCapabilityDenied", tc.name, err, tc.want)
		}
	}
}

// signedRootCap mints a root capability granted by a fresh local peer, signed,
// with its identities in included.
func signedRootCap(t *testing.T, createdAt, expiresAt uint64) (entity.Entity, map[hash.Hash]entity.Entity, crypto.PeerID) {
	t.Helper()
	localKP, _ := crypto.Generate()
	granteeKP, _ := crypto.Generate()
	localID, _ := localKP.IdentityEntity()
	granteeID, _ := granteeKP.IdentityEntity()
	e, err := types.CapabilityTokenData{
		Grants:    []types.GrantEntry{{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}, Resources: types.CapabilityScope{Include: []string{"/*/*"}}, Operations: types.CapabilityScope{Include: []string{"get"}}}},
		Granter:   types.SingleSigGranter(localID.ContentHash),
		Grantee:   granteeID.ContentHash,
		CreatedAt: createdAt,
		ExpiresAt: &expiresAt,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	sig := signCap(t, localKP, e, localID.ContentHash)
	return e, map[hash.Hash]entity.Entity{localID.ContentHash: localID, granteeID.ContentHash: granteeID, sig.ContentHash: sig, e.ContentHash: e}, localKP.PeerID()
}
