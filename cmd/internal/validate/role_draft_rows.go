package validate

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/role"
	rolesdk "go.entitychurch.org/entity-core-go/ext/role/sdk"
)

// Rows of PROPOSAL-ROLE-MINTS-ONLY-UNDER-A-CALLER-S-CAPABILITY-REFUSES-AT-ISSUE-
// WHAT-ITS-HOLDER-COULD-NOT-USE-AND-DECLARES-ITS-GRANT (the ROLE draft), §5.
// CAVEAT-MINT-11 is not here: its delegate is authored by the serving peer
// itself (ROLE §5.6 SI-19), which no external harness can be. It is driven
// in-process (ext/role TestRoleDraftR2_*).
const (
	rowRoleObserve1   = "role_observe_1_a_definition_written_by_put_mints_nothing"
	rowRoleObserve2   = "role_observe_2_an_assignment_written_by_put_mints_nothing"
	rowRoleChainDeny1 = "role_chain_deny_1_re_derive_under_a_denying_chain_is_refused_whole"

	refRoleObserve1   = "EXTENSION-ROLE draft (mints only under a caller's capability) §1 R1 and its row ROLE-OBSERVE-1 — a role with one assignee B; a definition of it written by system/tree put, not by any ROLE operation, granting system/tree put on /* → nothing is minted for B: B's role-derived tokens are unchanged. Control: system/role:define of the same role by a caller whose capability covers it → 200, and B's token is re-issued. Not applicable at a peer that does not install EXTENSION-ROLE"
	refRoleObserve2   = "EXTENSION-ROLE draft (mints only under a caller's capability) §1 R1, §4 and its row ROLE-OBSERVE-2 — an assignment of an existing role to C written by system/tree put, not by any ROLE operation → nothing is minted for C: no token under grants/role-derived/{ctx}/{C}/. Control: system/role:assign of the same role to another peer D → 200, and D holds a role-derived token. Not applicable at a peer that does not install EXTENSION-ROLE"
	refRoleChainDeny1 = "EXTENSION-ROLE draft (mints only under a caller's capability) §3 R3 and its row ROLE-CHAIN-DENY-1 — system/role:re-derive of a role with two assignees, presenting a leaf that covers the role's grants and carries {max_delegation_depth: 0} → 403 capability_denied, neither assignee's token changes: a denial read from the caller's chain refuses the whole operation, never skip-and-continue. Control: the same re-derive presenting a leaf with no caveats → 200, re_derived_count 2. Not applicable at a peer that does not install EXTENSION-ROLE"
)

// roleDraftNonce is a fresh context segment, so a re-run never meets its own
// earlier state.
func roleDraftNonce() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// derivedTokens lists the role-derived tokens bound for peer in roleCtx. An
// unbound prefix is no tokens; any other failure is an error, never "none".
func derivedTokens(ctx context.Context, client *PeerClient, roleCtx string, peer hash.Hash) (map[string]bool, error) {
	listing, _, err := client.TreeListing(ctx, role.RoleDerivedPeerPrefix(roleCtx, peer))
	if err != nil {
		if strings.Contains(err.Error(), "listing status 404") {
			return map[string]bool{}, nil
		}
		return nil, err
	}
	out := map[string]bool{}
	for k := range listing {
		out[k] = true
	}
	return out, nil
}

// roleTreeGetGrant is the grant every role in these rows defines: tree get
// under the context's shared prefix, which the harness's caller covers.
func roleTreeGetGrant(client *PeerClient, roleCtx string) types.GrantEntry {
	return treeGetGrant("/" + string(client.RemotePeerID()) + "/shared/" + roleCtx + "/*")
}

// roleSettle is how long a row waits for an observer that runs after a write
// returns before it reads what the observer would have minted.
const roleSettle = 300 * time.Millisecond

func probeRoleObserve1(ctx context.Context, client *PeerClient) CheckOutcome {
	sdk := rolesdk.NewClient(client)
	roleCtx, name := "validate/role-observe-1/"+roleDraftNonce(), "obs"
	b := client.IdentityEntity().ContentHash
	st, _, err := sdk.Define(ctx, roleCtx, name, []types.GrantEntry{roleTreeGetGrant(client, roleCtx)}, nil)
	if err != nil {
		return FailCheck("define: " + err.Error())
	}
	if st == 404 {
		return SkipCheck("not applicable: this peer serves no system/role (" + refRoleObserve1 + ")")
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("setup: define answered %d", st))
	}
	if st, _, err := sdk.Assign(ctx, roleCtx, b, name); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("setup: assign B answered %d (%v)", st, err))
	}
	before, err := derivedTokens(ctx, client, roleCtx, b)
	if err != nil || len(before) == 0 {
		return FailCheck(fmt.Sprintf("setup: B's role-derived tokens could not be read or are none (%d, %v)", len(before), err))
	}

	wide := types.GrantEntry{Handlers: types.CapabilityScope{Include: []string{"system/tree"}},
		Resources: types.CapabilityScope{Include: []string{"/*"}}, Operations: types.CapabilityScope{Include: []string{"put"}}}
	def, err := types.RoleData{Name: name, Grants: []types.GrantEntry{wide}}.ToEntity()
	if err != nil {
		return FailCheck(err.Error())
	}
	if _, err := client.TreePut(ctx, role.RoleDefinitionPath(roleCtx, name), def); err != nil {
		return SkipCheck("not applicable: the harness's capability does not cover a tree put on the definition path, so the row's input cannot be written (" + err.Error() + ")")
	}
	time.Sleep(roleSettle)
	after, err := derivedTokens(ctx, client, roleCtx, b)
	if err != nil {
		return FailCheck("read B's tokens after the put: " + err.Error())
	}
	for k := range after {
		if !before[k] {
			return FailCheck(fmt.Sprintf("a definition written by tree put, granting system/tree put on /*, minted %s for B: a definition ROLE did not admit is authority the peer signed for every assignee (%s)", k, refRoleObserve1))
		}
	}

	if st, _, err := sdk.Define(ctx, roleCtx, name, []types.GrantEntry{roleTreeGetGrant(client, roleCtx), treeGetGrant("/" + string(client.RemotePeerID()) + "/shared/" + roleCtx + "-more/*")}, nil); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("control: define of the role by a caller whose capability covers it answered %d (%v), want 200", st, err))
	}
	reissued, err := derivedTokens(ctx, client, roleCtx, b)
	if err != nil {
		return FailCheck("control: read B's tokens: " + err.Error())
	}
	for k := range reissued {
		if !after[k] {
			return PassCheck("a definition written by tree put minted nothing for B; control: define re-issued B's token")
		}
	}
	return FailCheck("control: define of the role re-issued no token for B, so the refusal arm proves nothing (" + refRoleObserve1 + ")")
}

func probeRoleObserve2(ctx context.Context, client *PeerClient) CheckOutcome {
	sdk := rolesdk.NewClient(client)
	roleCtx, name := "validate/role-observe-2/"+roleDraftNonce(), "obs"
	st, _, err := sdk.Define(ctx, roleCtx, name, []types.GrantEntry{roleTreeGetGrant(client, roleCtx)}, nil)
	if err != nil {
		return FailCheck("define: " + err.Error())
	}
	if st == 404 {
		return SkipCheck("not applicable: this peer serves no system/role (" + refRoleObserve2 + ")")
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("setup: define answered %d", st))
	}
	fresh := func() (hash.Hash, error) {
		kp, err := crypto.Generate()
		if err != nil {
			return hash.Hash{}, err
		}
		id, err := kp.IdentityEntity()
		return id.ContentHash, err
	}
	c, err := fresh()
	if err != nil {
		return FailCheck(err.Error())
	}
	asn, err := types.RoleAssignmentData{Role: name, AssignedBy: client.IdentityEntity().ContentHash, AssignedAt: uint64(time.Now().UnixMilli())}.ToEntity()
	if err != nil {
		return FailCheck(err.Error())
	}
	if _, err := client.TreePut(ctx, role.AssignmentPath(roleCtx, c, name), asn); err != nil {
		return SkipCheck("not applicable: the harness's capability does not cover a tree put on the assignment path, so the row's input cannot be written (" + err.Error() + ")")
	}
	time.Sleep(roleSettle)
	got, err := derivedTokens(ctx, client, roleCtx, c)
	if err != nil {
		return FailCheck("read C's tokens: " + err.Error())
	}
	if len(got) != 0 {
		return FailCheck(fmt.Sprintf("an assignment written by tree put minted %d token(s) for C: ROLE mints only under a caller's capability (%s)", len(got), refRoleObserve2))
	}

	d, err := fresh()
	if err != nil {
		return FailCheck(err.Error())
	}
	if st, _, err := sdk.Assign(ctx, roleCtx, d, name); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("control: assign of the role to D answered %d (%v), want 200", st, err))
	}
	dt, err := derivedTokens(ctx, client, roleCtx, d)
	if err != nil || len(dt) == 0 {
		return FailCheck(fmt.Sprintf("control: D holds no role-derived token after assign (%d, %v), so the refusal arm proves nothing (%s)", len(dt), err, refRoleObserve2))
	}
	return PassCheck("an assignment written by tree put minted nothing for C; control: assign minted D's token")
}

// caveatRoleReDerive authorizes system/role:re-derive on every role
// definition, for ROLE-CHAIN-DENY-1.
func caveatRoleReDerive() types.GrantEntry {
	return types.GrantEntry{Handlers: types.CapabilityScope{Include: []string{"system/role"}}, Resources: types.CapabilityScope{Include: []string{"/*/system/role/*"}}, Operations: types.CapabilityScope{Include: []string{"re-derive"}}}
}

func probeRoleChainDeny1(rig *caveatRig) CheckOutcome {
	sdk := rolesdk.NewClient(rig.admin)
	roleCtx, name := "validate/role-chain-deny-1/"+roleDraftNonce(), "r"
	st, _, err := sdk.Define(rig.ctx, roleCtx, name, []types.GrantEntry{roleTreeGetGrant(rig.admin, roleCtx)}, nil)
	if err != nil {
		return FailCheck("define: " + err.Error())
	}
	if st == 404 {
		return SkipCheck("not applicable: this peer serves no system/role (" + refRoleChainDeny1 + ")")
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("setup: define answered %d", st))
	}
	assignees := []hash.Hash{rig.admin.IdentityEntity().ContentHash, rig.f.IdentityEntity().ContentHash}
	for _, a := range assignees {
		if st, _, err := sdk.Assign(rig.ctx, roleCtx, a, name); err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("setup: assign answered %d (%v)", st, err))
		}
	}
	links := func() (map[hash.Hash]string, error) {
		out := map[hash.Hash]string{}
		for _, a := range assignees {
			ent, _, err := rig.admin.TreeGet(rig.ctx, role.DerivedTokenLinkPath(roleCtx, a, name))
			if err != nil {
				return nil, err
			}
			out[a] = ent.ContentHash.String()
		}
		return out, nil
	}
	reDerive := func(cav *types.DelegationCaveats) (uint, string, types.RoleReDeriveResultData, error) {
		ch, err := rig.chain(chainCap{grant: caveatRoleReDerive(), extra: []types.GrantEntry{caveatRead()}, caveats: cav})
		if err != nil {
			return 0, "", types.RoleReDeriveResultData{}, err
		}
		params, err := types.RoleReDeriveRequestData{Role: name}.ToEntity()
		if err != nil {
			return 0, "", types.RoleReDeriveResultData{}, err
		}
		env, err := executeWithSelfChainParams(rig.f, ch, fmt.Sprintf("entity://%s/system/role", rig.f.RemotePeerID()), "re-derive", params,
			&types.ResourceTarget{Targets: []string{role.RoleDefinitionPath(roleCtx, name)}})
		if err != nil {
			return 0, "", types.RoleReDeriveResultData{}, err
		}
		st, code, resp, err := statusCode(rig.f, env)
		var res types.RoleReDeriveResultData
		if err == nil && st == 200 {
			rd, derr := types.ExecuteResponseDataFromEntity(resp.Root)
			if derr == nil {
				_, derr = decodeResultData(rd, &res)
			}
			err = derr
		}
		return st, code, res, err
	}

	before, err := links()
	if err != nil {
		return FailCheck("setup: read the assignees' token links: " + err.Error())
	}
	zero := uint64(0)
	st, code, _, err := reDerive(&types.DelegationCaveats{MaxDelegationDepth: &zero})
	if err != nil {
		return FailCheck("send: " + err.Error())
	}
	if st != 403 || code != "capability_denied" {
		return FailCheck(fmt.Sprintf("re-derive under a leaf carrying max_delegation_depth 0 answered %d/%q, want 403/\"capability_denied\": a denial read from the caller's chain refuses the whole operation (%s)", st, code, refRoleChainDeny1))
	}
	after, err := links()
	if err != nil {
		return FailCheck("read the assignees' token links after the refusal: " + err.Error())
	}
	for a, h := range before {
		if after[a] != h {
			return FailCheck("a refused re-derive changed an assignee's token (" + refRoleChainDeny1 + ")")
		}
	}

	st, code, res, err := reDerive(nil)
	if err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("control: re-derive under a leaf with no caveats answered %d/%q (%v), want 200", st, code, err))
	}
	if res.ReDerivedCount != 2 {
		return FailCheck(fmt.Sprintf("control: re_derived_count %d, want 2 (skipped %d), so the refusal arm proves nothing (%s)", res.ReDerivedCount, len(res.SkippedGrantees), refRoleChainDeny1))
	}
	return PassCheck("under max_delegation_depth 0: 403 capability_denied, no assignee's token changed; control (no caveats): 200, re_derived_count 2")
}
