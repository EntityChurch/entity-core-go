package capability

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/types"
)

// TestMaxDelegationTTLNeedsExpiresAt pins core post-0.8.3.25 rev 13 S-8
// (K-24): under max_delegation_ttl a link with no expires_at is refused, and
// outside it the same link is accepted (TestIsAttenuatedExpiration).
func TestMaxDelegationTTLNeedsExpiresAt(t *testing.T) {
	ttl := uint64(3_600_000)
	now := FreshnessNow()
	parent := types.CapabilityTokenData{DelegationCaveats: &types.DelegationCaveats{MaxDelegationTTL: &ttl}}
	if err := checkDelegationCaveats(parent, types.CapabilityTokenData{CreatedAt: now}, 1, true); err == nil {
		t.Fatal("a link with no expires_at under max_delegation_ttl was accepted")
	}
	within := now + 60_000
	if err := checkDelegationCaveats(parent, types.CapabilityTokenData{CreatedAt: now, ExpiresAt: &within}, 1, true); err != nil {
		t.Fatalf("a link within max_delegation_ttl was refused: %v", err)
	}
	if err := checkDelegationCaveats(types.CapabilityTokenData{}, types.CapabilityTokenData{CreatedAt: now}, 1, true); err != nil {
		t.Fatalf("with no caveat a link with no expires_at was refused: %v", err)
	}
}
