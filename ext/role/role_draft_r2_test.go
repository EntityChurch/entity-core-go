package role

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/types"
)

// withParentCaveats re-mints the delegator's role-derived cap carrying cav and
// points the (delegator, role) linkage at it: B's role capability as -N rule 4
// left it after an assign under a caveated leaf.
func (f *delegateFixture) withParentCaveats(t *testing.T, cav *types.DelegationCaveats) {
	t.Helper()
	parent := types.CapabilityTokenData{
		Grants:            resolveGrants(f.roleGrants, f.contextStr, f.localIdentity.ContentHash),
		Granter:           types.SingleSigGranter(f.localIdentity.ContentHash),
		Grantee:           f.localIdentity.ContentHash,
		CreatedAt:         1200,
		DelegationCaveats: cav,
	}
	ent, err := parent.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.hctx.Store.Put(ent); err != nil {
		t.Fatal(err)
	}
	f.hctx.LocationIndex.Set(RoleDerivedTokenPath(f.contextStr, f.localIdentity.ContentHash, ent.ContentHash), ent.ContentHash)
	link, err := types.RoleDerivedTokenLinkData{TokenHash: ent.ContentHash, IssuedAt: parent.CreatedAt}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.hctx.Store.Put(link); err != nil {
		t.Fatal(err)
	}
	f.hctx.LocationIndex.Set(DerivedTokenLinkPath(f.contextStr, f.localIdentity.ContentHash, f.roleName), link.ContentHash)
}

// TestRoleDraftR2_DelegateRefusesAtIssueWhatItsHolderCouldNotUse is
// EXTENSION-ROLE draft R2 (§5.6 step 5a; CAVEAT-MINT-11): delegate judges the
// child where it will stand. B's role capability carrying max_delegation_depth
// 0 → 403 capability_denied, nothing bound under C; carrying
// max_delegation_ttl 0 → 403 capability_expired; carrying max_delegation_ttl
// 60000 → 200, the child expiring within created_at + 60000. Control: no
// caveats → 200.
//
// Red before: delegate never read the parent's caveats and answered B 200
// with a child the chain walk refuses at every use.
// Mutation: drop delegate's MintCaveats judgment → the first two arms read 200.
func TestRoleDraftR2_DelegateRefusesAtIssueWhatItsHolderCouldNotUse(t *testing.T) {
	zero, ttl := uint64(0), uint64(60_000)
	call := func(f *delegateFixture) (uint, string) {
		resp := f.callDelegate(t, types.RoleDelegateRequestData{
			Delegate: f.delegateIdentity.ContentHash, Context: f.contextStr, Role: f.roleName, Scope: f.literalScope(),
		})
		return resp.Status, errCode(t, resp)
	}
	underC := func(f *delegateFixture) int {
		return len(f.hctx.LocationIndex.List(RoleDerivedPeerPrefix(f.contextStr, f.delegateIdentity.ContentHash)))
	}

	for _, tc := range []struct {
		name string
		cav  *types.DelegationCaveats
		st   uint
		code string
	}{
		{"max_delegation_depth 0", &types.DelegationCaveats{MaxDelegationDepth: &zero}, 403, "capability_denied"},
		{"max_delegation_ttl 0", &types.DelegationCaveats{MaxDelegationTTL: &zero}, 403, "capability_expired"},
	} {
		f := newDelegateFixture(t)
		f.withParentCaveats(t, tc.cav)
		if st, code := call(f); st != tc.st || code != tc.code {
			t.Errorf("%s: delegate answered %d %q, want %d %s", tc.name, st, code, tc.st, tc.code)
		}
		if n := underC(f); n != 0 {
			t.Errorf("%s: a refused delegate bound %d token(s) under C", tc.name, n)
		}
	}

	f := newDelegateFixture(t)
	f.withParentCaveats(t, &types.DelegationCaveats{MaxDelegationTTL: &ttl})
	resp := f.callDelegate(t, types.RoleDelegateRequestData{
		Delegate: f.delegateIdentity.ContentHash, Context: f.contextStr, Role: f.roleName, Scope: f.literalScope(),
	})
	if resp.Status != 200 {
		t.Fatalf("max_delegation_ttl 60000: delegate answered %d %q, want 200", resp.Status, errCode(t, resp))
	}
	result, _ := types.RoleDelegateResultDataFromEntity(resp.Result)
	ent, _ := f.hctx.Store.Get(result.DelegationTokenHash)
	tok, _ := types.CapabilityTokenDataFromEntity(ent)
	if tok.ExpiresAt == nil || *tok.ExpiresAt > tok.CreatedAt+ttl {
		t.Errorf("max_delegation_ttl 60000: the child expires at %v (created_at %d), want within created_at + 60000", tok.ExpiresAt, tok.CreatedAt)
	}

	if st, code := call(newDelegateFixture(t)); st != 200 {
		t.Errorf("control: delegate under a caveat-free role capability answered %d %q, want 200", st, code)
	}
}
