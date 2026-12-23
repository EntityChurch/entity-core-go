package role

import (
	"context"
	"math"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Core -N Am. 1 §10.5 (R-A6) at ROLE: a role-derived token is a root minted
// at the assigner's request (ROLE §5.1, §5.3 item 4, RL2), so it stands as a
// child of the assigner's presented leaf and rule 4 reads that chain. The
// role handler's grant bounds the token's lifetime only, never its position
// (ROLE §5.3 item 1): its caveats do not bind the mint.

// withCallerCaveats re-mints the fixture's P→O caller capability carrying
// cav, and presents it.
func (f *operatorFixture) withCallerCaveats(t *testing.T, cav *types.DelegationCaveats) {
	t.Helper()
	d, err := types.CapabilityTokenDataFromEntity(f.localToOpCap)
	if err != nil {
		t.Fatal(err)
	}
	d.DelegationCaveats = cav
	ent, err := d.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.hctx.Store.Put(ent); err != nil {
		t.Fatal(err)
	}
	f.hctx.CallerCapability = ent
}

// withHandlerGrantCaveats re-mints the role handler's own grant carrying cav.
func (f *operatorFixture) withHandlerGrantCaveats(t *testing.T, cav *types.DelegationCaveats) {
	t.Helper()
	d, err := types.CapabilityTokenDataFromEntity(f.handlerGrant)
	if err != nil {
		t.Fatal(err)
	}
	d.DelegationCaveats = cav
	ent, err := d.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.hctx.Store.Put(ent); err != nil {
		t.Fatal(err)
	}
	f.hctx.HandlerGrant = ent
}

func (f *operatorFixture) assignedToken(t *testing.T, resp *handler.Response) types.CapabilityTokenData {
	t.Helper()
	if resp.Status != 200 {
		t.Fatalf("assign: %d (%s)", resp.Status, dumpResult(t, resp))
	}
	result, err := types.RoleAssignResultDataFromEntity(resp.Result)
	if err != nil || len(result.DerivedTokens) != 1 {
		t.Fatalf("assign result: %v %+v", err, result)
	}
	ent, ok := f.hctx.Store.Get(result.DerivedTokens[0])
	if !ok {
		t.Fatal("the derived token is not held")
	}
	tok, err := types.CapabilityTokenDataFromEntity(ent)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func errCode(t *testing.T, resp *handler.Response) string {
	t.Helper()
	var e types.ErrorData
	_ = ecf.Decode(resp.Result.Data, &e)
	return e.Code
}

func carriedDepth(tok types.CapabilityTokenData) *uint64 {
	if tok.DelegationCaveats == nil {
		return nil
	}
	return tok.DelegationCaveats.MaxDelegationDepth
}

// TestPost084NAm1_ARoleDerivedTokenIsAChildOfTheAssignersLeaf drives -N rule
// 4 at assign: under no_delegation, 403 capability_denied and nothing
// written; under max_delegation_depth 2, the token carries 1; under
// max_delegation_ttl 60000, it expires exactly at created_at + 60000. And
// the position: a role handler grant carrying no_delegation does not refuse
// the assign, and its caveats are not carried.
//
// Red before: assign read scope (RL2) and time, never the caveats.
func TestPost084NAm1_ARoleDerivedTokenIsAChildOfTheAssignersLeaf(t *testing.T) {
	yes := true
	two, ttl := uint64(2), uint64(60_000)

	f := newOperatorFixture(t)
	f.withCallerCaveats(t, &types.DelegationCaveats{NoDelegation: &yes})
	resp := f.callAssign(t, f.assigneeIdentity.ContentHash)
	if resp.Status != 403 || errCode(t, resp) != "capability_denied" {
		t.Fatalf("assign under a no_delegation leaf: %d %q, want 403 capability_denied", resp.Status, errCode(t, resp))
	}
	if f.hctx.LocationIndex.Has(AssignmentPath(f.contextStr, f.assigneeIdentity.ContentHash, f.roleName)) {
		t.Fatal("a refused assign bound the assignment")
	}
	if entries := f.hctx.LocationIndex.List(RoleDerivedPeerPrefix(f.contextStr, f.assigneeIdentity.ContentHash)); len(entries) != 0 {
		t.Fatalf("a refused assign bound %d role-derived token(s)", len(entries))
	}

	f = newOperatorFixture(t)
	f.withCallerCaveats(t, &types.DelegationCaveats{MaxDelegationDepth: &two})
	tok := f.assignedToken(t, f.callAssign(t, f.assigneeIdentity.ContentHash))
	if d := carriedDepth(tok); d == nil || *d != 1 {
		t.Fatalf("under a leaf carrying max_delegation_depth 2 the token carries %v, want 1 (a child of the leaf)", d)
	}

	f = newOperatorFixture(t)
	f.withCallerCaveats(t, &types.DelegationCaveats{MaxDelegationTTL: &ttl})
	tok = f.assignedToken(t, f.callAssign(t, f.assigneeIdentity.ContentHash))
	if tok.ExpiresAt == nil || *tok.ExpiresAt != tok.CreatedAt+ttl {
		t.Fatalf("under a leaf carrying max_delegation_ttl 60000 the token expires at %v (created_at %d), want exactly created_at + 60000", tok.ExpiresAt, tok.CreatedAt)
	}
	if tok.DelegationCaveats != nil {
		t.Fatalf("the ttl was carried: %+v (it clamps, never carries)", tok.DelegationCaveats)
	}

	// -N Am. 3 §12: the clamp does not exempt the mint from §6.2 rule 2. A
	// leaf carrying max_delegation_ttl 0 leaves the token no lifetime: 403
	// capability_expired, and nothing written. Mutation: drop assign's
	// empty-interval refusal → a token that is already expired is minted.
	zero := uint64(0)
	f = newOperatorFixture(t)
	f.withCallerCaveats(t, &types.DelegationCaveats{MaxDelegationTTL: &zero})
	resp = f.callAssign(t, f.assigneeIdentity.ContentHash)
	if resp.Status != 403 || errCode(t, resp) != "capability_expired" {
		t.Fatalf("assign under a max_delegation_ttl 0 leaf: %d %q, want 403 capability_expired", resp.Status, errCode(t, resp))
	}
	if f.hctx.LocationIndex.Has(AssignmentPath(f.contextStr, f.assigneeIdentity.ContentHash, f.roleName)) {
		t.Fatal("a refused assign bound the assignment")
	}

	// Position: the handler's grant bounds the lifetime only.
	f = newOperatorFixture(t)
	f.withHandlerGrantCaveats(t, &types.DelegationCaveats{NoDelegation: &yes})
	tok = f.assignedToken(t, f.callAssign(t, f.assigneeIdentity.ContentHash))
	if tok.DelegationCaveats != nil || tok.ExpiresAt != nil {
		t.Fatalf("under a caveat-free leaf and a no_delegation handler grant the token carries %+v, expires %v; want neither: the grant does not position the mint", tok.DelegationCaveats, tok.ExpiresAt)
	}
}

// TestPost084NAm1_ReDeriveIsJudgedAsADelegationFromItsCaller: re-derive mints
// at its caller's request. Under a leaf carrying no_delegation it is refused
// 403 capability_denied before the cascade, and the assignee keeps T_old;
// under max_delegation_depth 2 the re-issued token carries 1.
func TestPost084NAm1_ReDeriveIsJudgedAsADelegationFromItsCaller(t *testing.T) {
	f := newOperatorFixture(t)
	_ = f.assignedToken(t, f.callAssign(t, f.assigneeIdentity.ContentHash))
	before, ok := loadDerivedTokenLink(f.hctx.Store, f.hctx.LocationIndex, f.contextStr, f.assigneeIdentity.ContentHash, f.roleName)
	if !ok {
		t.Fatal("fixture: no linkage after assign")
	}
	reDerive := func() *handler.Response {
		t.Helper()
		params, err := types.RoleReDeriveRequestData{Role: f.roleName}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		f.hctx.Resource = &types.ResourceTarget{Targets: []string{RoleDefinitionPath(f.contextStr, f.roleName)}}
		resp, err := f.h.Handle(context.Background(), &handler.Request{Operation: "re-derive", Params: params, Context: f.hctx})
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	yes := true
	f.withCallerCaveats(t, &types.DelegationCaveats{NoDelegation: &yes})
	if resp := reDerive(); resp.Status != 403 || errCode(t, resp) != "capability_denied" {
		t.Fatalf("re-derive under a no_delegation leaf: %d %q, want 403 capability_denied", resp.Status, errCode(t, resp))
	}
	after, _ := loadDerivedTokenLink(f.hctx.Store, f.hctx.LocationIndex, f.contextStr, f.assigneeIdentity.ContentHash, f.roleName)
	if after.TokenHash != before.TokenHash {
		t.Fatal("a refused re-derive replaced the assignee's token")
	}

	// EXTENSION-ROLE draft R3 (ROLE-CHAIN-DENY-1): a denial read from the
	// caller's chain refuses the whole re-derive, never skip-and-continue;
	// and a chain whose ttl leaves every token no lifetime is §6.2 rule 2's
	// 403 capability_expired (-N Am. 3), the assignee's token unchanged.
	zero := uint64(0)
	for _, tc := range []struct {
		name string
		cav  *types.DelegationCaveats
		code string
	}{
		{"max_delegation_depth 0", &types.DelegationCaveats{MaxDelegationDepth: &zero}, "capability_denied"},
		{"max_delegation_ttl 0", &types.DelegationCaveats{MaxDelegationTTL: &zero}, "capability_expired"},
	} {
		f.withCallerCaveats(t, tc.cav)
		if resp := reDerive(); resp.Status != 403 || errCode(t, resp) != tc.code {
			t.Fatalf("re-derive under a %s leaf: %d %q, want 403 %s", tc.name, resp.Status, errCode(t, resp), tc.code)
		}
		if after, _ := loadDerivedTokenLink(f.hctx.Store, f.hctx.LocationIndex, f.contextStr, f.assigneeIdentity.ContentHash, f.roleName); after.TokenHash != before.TokenHash {
			t.Fatalf("a re-derive refused under %s replaced the assignee's token", tc.name)
		}
	}

	two := uint64(2)
	f.withCallerCaveats(t, &types.DelegationCaveats{MaxDelegationDepth: &two})
	resp := reDerive()
	if resp.Status != 200 {
		t.Fatalf("re-derive under a depth-2 leaf: %d (%s)", resp.Status, dumpResult(t, resp))
	}
	link, _ := loadDerivedTokenLink(f.hctx.Store, f.hctx.LocationIndex, f.contextStr, f.assigneeIdentity.ContentHash, f.roleName)
	ent, ok := f.hctx.Store.Get(link.TokenHash)
	if !ok || link.TokenHash == before.TokenHash {
		t.Fatal("re-derive issued no new token")
	}
	tok, _ := types.CapabilityTokenDataFromEntity(ent)
	if d := carriedDepth(tok); d == nil || *d != 1 {
		t.Fatalf("the re-derived token carries %v, want max_delegation_depth 1", d)
	}
}

// TestRoleTTL_AnOverflowingTTLDropsOut is ROLE §5.3's "an unrepresentable one
// is DROPPED — never saturated" (and core -N Am. 1 §10.3's R-A5): a role ttl
// of 2^64-1 with no other bound gives the token no expires_at.
func TestRoleTTL_AnOverflowingTTLDropsOut(t *testing.T) {
	f := newOperatorFixture(t)
	metadata, err := cbor.Marshal(map[string]any{"ttl": uint64(math.MaxUint64)})
	if err != nil {
		t.Fatal(err)
	}
	def, _ := types.RoleData{Name: f.roleName, Grants: f.roleGrants, Metadata: metadata}.ToEntity()
	f.hctx.Store.Put(def)
	f.hctx.LocationIndex.Set(RoleDefinitionPath(f.contextStr, f.roleName), def.ContentHash)
	tok := f.assignedToken(t, f.callAssign(t, f.assigneeIdentity.ContentHash))
	if tok.ExpiresAt != nil {
		t.Fatalf("a role ttl of 2^64-1 gave expires_at %d, want none", *tok.ExpiresAt)
	}
	if got := roleTTLBound(10, nil); got != nil {
		t.Fatal("no ttl gave a bound")
	}
	ten := uint64(10)
	if got := roleTTLBound(5, &ten); got == nil || *got != 15 {
		t.Fatalf("roleTTLBound(5, 10) = %v, want 15", got)
	}
}

// TestPost084NAm2_DefineUnderADenyingChainRefusesBeforeItsFirstWrite —
// CAVEAT-MINT-9 (core -N Am. 2 rule 4; arch -10-c ②(c)): define's cascade
// mints at its caller's request, so under a leaf carrying no_delegation define
// is refused 403 capability_denied before it writes the definition, and the
// assignee keeps T_old. go wrote the definition and skipped the cascade until
// 2026-12-10. The control (a depth-2 leaf) writes the definition and
// re-issues the token.
func TestPost084NAm2_DefineUnderADenyingChainRefusesBeforeItsFirstWrite(t *testing.T) {
	f := newOperatorFixture(t)
	_ = f.assignedToken(t, f.callAssign(t, f.assigneeIdentity.ContentHash))
	defPath := RoleDefinitionPath(f.contextStr, f.roleName)
	defBefore, _ := f.hctx.LocationIndex.Get(defPath)
	before, ok := loadDerivedTokenLink(f.hctx.Store, f.hctx.LocationIndex, f.contextStr, f.assigneeIdentity.ContentHash, f.roleName)
	if !ok {
		t.Fatal("fixture: no linkage after assign")
	}
	define := func(note string) *handler.Response {
		t.Helper()
		metadata, _ := cbor.Marshal(map[string]any{"note": note})
		// The role's grants with its context resolved: RL2 at define time
		// reads them against the caller as written, so both arms differ only
		// in the caller's caveats.
		grants := []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"shared/" + f.contextStr + "/*"}},
			Operations: types.CapabilityScope{Include: []string{"get", "list"}},
		}}
		params, err := types.RoleDefineRequestData{Grants: grants, Metadata: metadata}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		f.hctx.Resource = &types.ResourceTarget{Targets: []string{defPath}}
		resp, err := f.h.Handle(context.Background(), &handler.Request{Operation: "define", Params: params, Context: f.hctx})
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	yes := true
	f.withCallerCaveats(t, &types.DelegationCaveats{NoDelegation: &yes})
	if resp := define("denied"); resp.Status != 403 || errCode(t, resp) != "capability_denied" {
		t.Fatalf("define under a no_delegation leaf: %d %q, want 403 capability_denied", resp.Status, errCode(t, resp))
	}
	if got, _ := f.hctx.LocationIndex.Get(defPath); got != defBefore {
		t.Fatal("a refused define wrote the definition")
	}
	if after, _ := loadDerivedTokenLink(f.hctx.Store, f.hctx.LocationIndex, f.contextStr, f.assigneeIdentity.ContentHash, f.roleName); after.TokenHash != before.TokenHash {
		t.Fatal("a refused define replaced the assignee's token")
	}

	two := uint64(2)
	f.withCallerCaveats(t, &types.DelegationCaveats{MaxDelegationDepth: &two})
	if resp := define("control"); resp.Status != 200 {
		t.Fatalf("control: define under a depth-2 leaf: %d (%s)", resp.Status, dumpResult(t, resp))
	}
	if got, _ := f.hctx.LocationIndex.Get(defPath); got == defBefore {
		t.Fatal("control: define wrote no new definition")
	}
	if after, _ := loadDerivedTokenLink(f.hctx.Store, f.hctx.LocationIndex, f.contextStr, f.assigneeIdentity.ContentHash, f.roleName); after.TokenHash == before.TokenHash {
		t.Fatal("control: define re-issued no token")
	}
}

// TestRoleDraftR3_DefineRefusesByTheCallersChainWithNoAssignee is
// EXTENSION-ROLE draft R3: the refusal depends on the request alone, whether
// or not the role has assignees. With no assignee, define under a leaf
// carrying max_delegation_depth 0 is 403 capability_denied, and under one
// carrying max_delegation_ttl 0 is 403 capability_expired (core §6.2 rule 2,
// -N Am. 3); neither writes the definition. Read the other way, the answer
// would tell a caller who cannot read the assignments whether there are any.
// Mutation: drop refuseCascadeByChain's ttl arm → the second arm reads 200.
func TestRoleDraftR3_DefineRefusesByTheCallersChainWithNoAssignee(t *testing.T) {
	zero := uint64(0)
	for _, tc := range []struct {
		name string
		cav  *types.DelegationCaveats
		code string
	}{
		{"max_delegation_depth 0", &types.DelegationCaveats{MaxDelegationDepth: &zero}, "capability_denied"},
		{"max_delegation_ttl 0", &types.DelegationCaveats{MaxDelegationTTL: &zero}, "capability_expired"},
	} {
		f := newOperatorFixture(t)
		defPath := RoleDefinitionPath(f.contextStr, f.roleName)
		defBefore, _ := f.hctx.LocationIndex.Get(defPath)
		f.withCallerCaveats(t, tc.cav)
		params, err := types.RoleDefineRequestData{Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"shared/" + f.contextStr + "/*"}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
		}}}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		f.hctx.Resource = &types.ResourceTarget{Targets: []string{defPath}}
		resp, err := f.h.Handle(context.Background(), &handler.Request{Operation: "define", Params: params, Context: f.hctx})
		if err != nil {
			t.Fatal(err)
		}
		if resp.Status != 403 || errCode(t, resp) != tc.code {
			t.Errorf("define with no assignee under a %s leaf: %d %q, want 403 %s", tc.name, resp.Status, errCode(t, resp), tc.code)
		}
		if got, _ := f.hctx.LocationIndex.Get(defPath); got != defBefore {
			t.Errorf("a define refused under %s wrote the definition", tc.name)
		}
	}
}
