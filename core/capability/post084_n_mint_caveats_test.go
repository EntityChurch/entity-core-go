package capability

import (
	"errors"
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

func u64(v uint64) *uint64 { return &v }
func yes() *bool           { b := true; return &b }

// TestPost084N_MintCaveatsDepthArithmetic pins core -N DRAFT 1 §5.7
// mint_caveats' arithmetic as the draft states it: the minted authority is a
// child of the leaf, so it is j + 1 hops below chain[j] and carries
// min over j of (D_j − (j + 1)). Each case is the draft's own (§9 item 1's
// worked example; §6 CAVEAT-MINT-3 and -5b, where an off-by-one shows): under
// D_j − j every "carries" would be one more, and under D_j − (j + 2) one less
// and the depth-1 leaf would deny. A denial carries depth 0, never a depth
// read off the chain that denied (Am. 4 13.2, §10.4).
func TestPost084N_MintCaveatsDepthArithmetic(t *testing.T) {
	cav := func(c *types.DelegationCaveats) types.CapabilityTokenData {
		return types.CapabilityTokenData{DelegationCaveats: c}
	}
	none := types.CapabilityTokenData{}
	for _, tc := range []struct {
		name    string
		chain   []types.CapabilityTokenData
		deny    bool
		carries *uint64
	}{
		{"no caveats anywhere: imposes none", []types.CapabilityTokenData{none, none}, false, nil},
		{"CAVEAT-MINT-3: leaf depth 2 → carries 1", []types.CapabilityTokenData{cav(&types.DelegationCaveats{MaxDelegationDepth: u64(2)}), none}, false, u64(1)},
		{"CAVEAT-MINT-3 control: leaf depth 1 → carries 0 (§9 worked example, the child's holder)", []types.CapabilityTokenData{cav(&types.DelegationCaveats{MaxDelegationDepth: u64(1)}), none}, false, u64(0)},
		{"leaf depth 0 → denied", []types.CapabilityTokenData{cav(&types.DelegationCaveats{MaxDelegationDepth: u64(0)}), none}, true, nil},
		{"CAVEAT-MINT-5: depth 2 one hop above the leaf → carries 0", []types.CapabilityTokenData{none, cav(&types.DelegationCaveats{MaxDelegationDepth: u64(2)}), none}, false, u64(0)},
		{"CAVEAT-MINT-5 control: depth 1 one hop above the leaf → denied (§9 worked example, the grandchild's holder)", []types.CapabilityTokenData{none, cav(&types.DelegationCaveats{MaxDelegationDepth: u64(1)}), none}, true, nil},
		{"CAVEAT-MINT-5b: depth 3 one hop above the leaf → carries 1 (Am. 4 13.1: neither off-by-one, no floor in the way)", []types.CapabilityTokenData{none, cav(&types.DelegationCaveats{MaxDelegationDepth: u64(3)}), none}, false, u64(1)},
		{"the least over the chain", []types.CapabilityTokenData{cav(&types.DelegationCaveats{MaxDelegationDepth: u64(5)}), cav(&types.DelegationCaveats{MaxDelegationDepth: u64(3)}), none}, false, u64(1)},
		{"CAVEAT-MINT-1: no_delegation on the leaf → denied", []types.CapabilityTokenData{cav(&types.DelegationCaveats{NoDelegation: yes()}), none}, true, nil},
		{"a caveat not understood on the leaf → denied", []types.CapabilityTokenData{cav(&types.DelegationCaveats{Unread: "future_caveat"}), none}, true, nil},
		{"no_delegation on the leaf under depth 5 → denied, and carries 0, never 4 (Am. 4 13.2)", []types.CapabilityTokenData{cav(&types.DelegationCaveats{NoDelegation: yes()}), cav(&types.DelegationCaveats{MaxDelegationDepth: u64(5)}), none}, true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			carry, err := MintCaveats(tc.chain, 1_000_000)
			if tc.deny {
				if !IsMintCaveatDenied(err) || !errors.Is(err, ecerrors.ErrCapabilityDenied) {
					t.Fatalf("got %v, want a rule-4 denial (403 capability_denied)", err)
				}
				if carry.Depth == nil || *carry.Depth != 0 {
					t.Fatalf("a denial carries %v, want max_delegation_depth 0 for a caller that does not refuse (§10.4)", carry.Depth)
				}
				return
			}
			if err != nil {
				t.Fatalf("denied: %v", err)
			}
			switch {
			case tc.carries == nil && carry.Depth != nil:
				t.Fatalf("carries max_delegation_depth %d, want none", *carry.Depth)
			case tc.carries != nil && (carry.Depth == nil || *carry.Depth != *tc.carries):
				t.Fatalf("carries %v, want max_delegation_depth %d", carry.Depth, *tc.carries)
			}
			if c := carry.Caveats(); (c == nil) != (tc.carries == nil) {
				t.Fatalf("Caveats() = %+v", c)
			}
		})
	}
}

// TestPost084N_MintCaveatsClampsTheLifetime is rule 4's time half
// (CAVEAT-MINT-4): under max_delegation_ttl the mint is never refused for the
// ttl; its expires_at is clamped within created_at + the least ttl, and the
// ttl is not carried.
func TestPost084N_MintCaveatsClampsTheLifetime(t *testing.T) {
	chain := []types.CapabilityTokenData{
		{DelegationCaveats: &types.DelegationCaveats{MaxDelegationTTL: u64(60_000)}},
		{DelegationCaveats: &types.DelegationCaveats{MaxDelegationTTL: u64(90_000)}},
	}
	created := uint64(5_000_000)
	carry, err := MintCaveats(chain, created)
	if err != nil {
		t.Fatalf("a ttl caveat refused the mint: %v", err)
	}
	if carry.TTL == nil || *carry.TTL != 60_000 {
		t.Fatalf("ttl in force %v, want the least, 60000", carry.TTL)
	}
	if c := carry.Caveats(); c != nil {
		t.Fatalf("the ttl was carried: %+v", c)
	}
	if exp := carry.ClampExpiry(created, u64(created+3_600_000)); exp == nil || *exp != created+60_000 {
		t.Fatalf("an hour clamped to %v, want created_at + 60000", exp)
	}
	if exp := carry.ClampExpiry(created, nil); exp == nil || *exp != created+60_000 {
		t.Fatalf("no expiry clamped to %v, want created_at + 60000", exp)
	}
	if exp := carry.ClampExpiry(created, u64(created+10)); *exp != created+10 {
		t.Fatalf("a shorter expiry moved: %d", *exp)
	}
	if l := carry.ClampLifetime(u64(3_600_000)); *l != 60_000 {
		t.Fatalf("lifetime %d, want 60000", *l)
	}
}

// TestPost084N_ChainOfFollowsMintedUnder: stored authority carries nothing
// itself and is bounded through the chain its minted_under names (-N rule 4):
// a grant minted under a leaf with max_delegation_depth 2 sits one hop below
// the leaf, so a mint from the grant carries 0; the same leaf presented
// directly carries 1. An unresolvable minted_under refuses.
func TestPost084N_ChainOfFollowsMintedUnder(t *testing.T) {
	mk := func(d types.CapabilityTokenData) entity.Entity {
		t.Helper()
		e, err := d.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	granter := types.SingleSigGranter(hash.Hash{Algorithm: hash.AlgorithmSHA256, Digest: [64]byte{1}})
	root := mk(types.CapabilityTokenData{Granter: granter, CreatedAt: 1})
	rh := root.ContentHash
	leaf := mk(types.CapabilityTokenData{Granter: granter, CreatedAt: 2, Parent: &rh, DelegationCaveats: &types.DelegationCaveats{MaxDelegationDepth: u64(2)}})
	lh := leaf.ContentHash
	grant := mk(types.CapabilityTokenData{Granter: granter, CreatedAt: 3, MintedUnder: &lh})
	held := map[hash.Hash]entity.Entity{root.ContentHash: root, leaf.ContentHash: leaf, grant.ContentHash: grant}
	resolve := func(h hash.Hash) (entity.Entity, bool) { e, ok := held[h]; return e, ok }

	if c, err := MintCaveatsFor(leaf, resolve, 10); err != nil || c.Depth == nil || *c.Depth != 1 {
		t.Fatalf("the leaf presented: %v %v, want carries 1", c.Depth, err)
	}
	chain, err := ChainOf(grant, resolve)
	if err != nil || len(chain) != 3 {
		t.Fatalf("ChainOf(grant) = %d links, %v; want [grant, leaf, root]", len(chain), err)
	}
	if c, err := MintCaveatsFor(grant, resolve, 10); err != nil || c.Depth == nil || *c.Depth != 0 {
		t.Fatalf("a mint from the grant: %v %v, want carries 0", c.Depth, err)
	}
	// Every hop (arch -21-f §4, K-21c-1; keystone -21-c §2): a handler's
	// own-behalf register mints a second grant under the first. Its chain
	// goes on through the first grant's minted_under to the leaf, so the
	// leaf's depth 2 is spent and a mint from it is refused. Parent-only, the
	// chain stops at the first grant, which carries nothing, and a depth of 2
	// would admit a third level.
	gh := grant.ContentHash
	grant2 := mk(types.CapabilityTokenData{Granter: granter, CreatedAt: 4, MintedUnder: &gh})
	held[grant2.ContentHash] = grant2
	if chain, err := ChainOf(grant2, resolve); err != nil || len(chain) != 4 {
		t.Fatalf("ChainOf(grant2) = %d links, %v; want [grant2, grant, leaf, root]", len(chain), err)
	}
	if _, err := MintCaveatsFor(grant2, resolve, 10); !IsMintCaveatDenied(err) {
		t.Fatalf("a mint two own-behalf hops below a depth-2 leaf: %v, want refused", err)
	}
	delete(held, leaf.ContentHash)
	if _, err := MintCaveatsFor(grant, resolve, 10); !IsMintCaveatDenied(err) {
		t.Fatalf("an unresolvable minted_under chain: %v, want refused", err)
	}
}

// TestPost084N_ADenialKeepsTheTTLAndCarriesDepthZero: a caller that does not
// refuse (the handshake, -N §4.4; an empty mint, N-e) still clamps by the
// chain's ttl, and the depth it carries is 0, not one computed before the
// chain denied (Am. 4 13.2, §10.4).
func TestPost084N_ADenialKeepsTheTTLAndCarriesDepthZero(t *testing.T) {
	chain := []types.CapabilityTokenData{
		{DelegationCaveats: &types.DelegationCaveats{NoDelegation: yes(), MaxDelegationTTL: u64(60_000)}},
		{DelegationCaveats: &types.DelegationCaveats{MaxDelegationDepth: u64(4)}},
	}
	carry, err := MintCaveats(chain, 1_000)
	if !IsMintCaveatDenied(err) {
		t.Fatalf("got %v, want a denial", err)
	}
	if carry.TTL == nil || *carry.TTL != 60_000 {
		t.Fatalf("ttl with the denial %v, want 60000", carry.TTL)
	}
	if c := carry.Caveats(); c == nil || c.MaxDelegationDepth == nil || *c.MaxDelegationDepth != 0 {
		t.Fatalf("a denial carries %+v, want max_delegation_depth 0", c)
	}
}
