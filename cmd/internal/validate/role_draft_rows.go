package validate

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"slices"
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
	rowRoleObserve1        = "role_observe_1_a_definition_written_by_put_mints_nothing"
	rowRoleObserve2        = "role_observe_2_an_assignment_written_by_put_mints_nothing"
	rowRoleChainDeny1      = "role_chain_deny_1_re_derive_under_a_denying_chain_is_refused_whole"
	rowRoleTemplateDims    = "role_template_dimensions_context_and_peer_id_substitute_into_handlers_and_resources_only"
	rowRoleDefineReadable1 = "role_define_readable_1_an_unreadable_grant_is_400_before_rl2"

	refRoleObserve1        = "EXTENSION-ROLE draft (mints only under a caller's capability) §1 R1 and its row ROLE-OBSERVE-1 — a role with one assignee B; a definition of it written by system/tree put, not by any ROLE operation, granting system/tree put on /* → nothing is minted for B: B's role-derived tokens are unchanged. Control: system/role:define of the same role by a caller whose capability covers it → 200, and B's token is re-issued. Not applicable at a peer that does not install EXTENSION-ROLE"
	refRoleObserve2        = "EXTENSION-ROLE draft (mints only under a caller's capability) §1 R1, §4 and its row ROLE-OBSERVE-2 — an assignment of an existing role to C written by system/tree put, not by any ROLE operation → nothing is minted for C: no token under grants/role-derived/{ctx}/{C}/. Control: system/role:assign of the same role to another peer D → 200, and D holds a role-derived token. Not applicable at a peer that does not install EXTENSION-ROLE"
	refRoleTemplateDims    = "EXTENSION-ROLE 2.10 §5.2 (templates substitute into handlers and resources only, not peers, operations or constraints) and §4.6 (derivation deterministic across implementations); row ROLE-TEMPLATE-DIMENSIONS — a role whose one grant has resources [shared/{context}/*, by/{peer_id}/*], handlers [{context}/h], operations [op-{context}], assigned to P → the derived capability's resources and handlers are substituted, its operations exactly as written; a grant naming peers [a literal peer id] is admitted and carried as written; one naming peers [{peer_id}] is refused 400 invalid_request at every definer, before RL2 (§9.6 as amended by PROPOSAL-ROLE-MINTS-ONLY-UNDER-A-CALLER-S-CAPABILITY-REFUSES-AT-ISSUE-WHAT-ITS-HOLDER-COULD-NOT-USE-AND-DECLARES-ITS-GRANT Am. 3 §10.2, §10.3: core §3.6 readability at mint). Red when operations are substituted or the peers template is admitted. Not applicable at a peer that does not install EXTENSION-ROLE"
	refRoleDefineReadable1 = "EXTENSION-ROLE §9.6 as amended by PROPOSAL-ROLE-MINTS-ONLY-UNDER-A-CALLER-S-CAPABILITY-REFUSES-AT-ISSUE-WHAT-ITS-HOLDER-COULD-NOT-USE-AND-DECLARES-ITS-GRANT Am. 3 §10.3, its row ROLE-DEFINE-READABLE-1 (§10.4): system/role:define of a role with one assignee P, redefined with one grant whose peers is [{peer_id}] by a caller whose capability covers * → 400 invalid_request; the definition is unchanged and P's token link is unchanged. Control: the same redefinition with peers [a literal peer id] → 200, and P's re-derived token's grant carries peers [that id] as written. Red when RL2 runs first (403 scope_exceeds_authority). Not applicable at a peer that does not install EXTENSION-ROLE"
	refRoleChainDeny1      = "EXTENSION-ROLE draft (mints only under a caller's capability) §3 R3 and its row ROLE-CHAIN-DENY-1 — system/role:re-derive of a role with two assignees, presenting a leaf that covers the role's grants and carries {max_delegation_depth: 0} → 403 capability_denied, neither assignee's token changes: a denial read from the caller's chain refuses the whole operation, never skip-and-continue. Control: the same re-derive presenting a leaf with no caveats → 200, re_derived_count 2. Not applicable at a peer that does not install EXTENSION-ROLE"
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

// probeRoleTemplateDims drives ROLE-TEMPLATE-DIMENSIONS: §5.2 substitutes
// {context} and {peer_id} into handlers and resources only. A kernel that
// also substitutes operations and peers derives a different capability from
// the same definition than one that reads the text.
//
// The peers dimension has no substituted form: a peers template copied as
// written is unreadable (core §3.6), so define refuses it at every definer
// (arch -18-l A-18l-2). A literal peer id is the admitted control.
func probeRoleTemplateDims(ctx context.Context, client *PeerClient) CheckOutcome {
	sdk := rolesdk.NewClient(client)
	base := "validate/role-template-dims/" + roleDraftNonce()
	p := client.IdentityEntity().ContentHash
	server := "/" + string(client.RemotePeerID()) + "/"
	grant := func() types.GrantEntry {
		return types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"{context}/h"}},
			Resources:  types.CapabilityScope{Include: []string{server + "shared/{context}/*", server + "by/{peer_id}/*"}},
			Operations: types.CapabilityScope{Include: []string{"op-{context}"}},
		}
	}
	// derive defines one role in roleCtx, assigns it to p and returns the
	// one grant of the derived capability. defineStatus is non-zero when
	// define answered anything but 200.
	derive := func(roleCtx string, g types.GrantEntry) (got types.GrantEntry, defineStatus uint, fail *CheckOutcome) {
		st, _, err := sdk.Define(ctx, roleCtx, "dims", []types.GrantEntry{g}, nil)
		if err != nil {
			o := FailCheck("define: " + err.Error())
			return got, 0, &o
		}
		if st != 200 {
			return got, st, nil
		}
		st, asn, err := sdk.Assign(ctx, roleCtx, p, "dims")
		if err != nil || st != 200 {
			o := FailCheck(fmt.Sprintf("setup: assign P answered %d (%v)", st, err))
			return got, 0, &o
		}
		if len(asn.DerivedTokens) != 1 {
			o := FailCheck(fmt.Sprintf("setup: assign derived %d tokens, want 1", len(asn.DerivedTokens)))
			return got, 0, &o
		}
		capEnt, _, err := client.TreeGet(ctx, role.RoleDerivedTokenPath(roleCtx, p, asn.DerivedTokens[0]))
		if err != nil {
			o := FailCheck("read the derived capability: " + err.Error())
			return got, 0, &o
		}
		tok, err := types.CapabilityTokenDataFromEntity(capEnt)
		if err != nil {
			o := FailCheck("decode the derived capability: " + err.Error())
			return got, 0, &o
		}
		if len(tok.Grants) != 1 {
			o := FailCheck(fmt.Sprintf("the derived capability carries %d grants, want 1", len(tok.Grants)))
			return got, 0, &o
		}
		return tok.Grants[0], 0, nil
	}

	// Arm 1: operations, with handlers and resources as the control.
	ctx1 := base + "/ops"
	got, st, fail := derive(ctx1, grant())
	if fail != nil {
		return *fail
	}
	if st == 404 {
		return SkipCheck("not applicable: this peer serves no system/role (" + refRoleTemplateDims + ")")
	}
	if st != 0 {
		return FailCheck(fmt.Sprintf("setup: define of a role templating handlers, resources and operations answered %d, want 200", st))
	}
	if g := got.Operations.Include; len(g) != 1 || g[0] != "op-{context}" {
		return FailCheck(fmt.Sprintf("operations %v, want [op-{context}] as written: a template was substituted outside handlers and resources (%s)", g, refRoleTemplateDims))
	}
	wantRes := []string{"shared/" + ctx1 + "/*", "by/" + role.HashHex(p) + "/*"}
	if g := got.Resources.Include; len(g) != 2 || !strings.HasSuffix(g[0], wantRes[0]) || !strings.HasSuffix(g[1], wantRes[1]) {
		return FailCheck(fmt.Sprintf("control: resources %v, want suffixes %v; the substituted dimensions must still resolve, or the as-written arm proves nothing", g, wantRes))
	}
	if g := got.Handlers.Include; len(g) != 1 || g[0] != ctx1+"/h" {
		return FailCheck(fmt.Sprintf("control: handlers %v, want [%s/h]", g, ctx1))
	}

	// Arm 2: peers, a literal peer id: readable (core §3.6), within the
	// harness's own peers (the serving peer), admitted and carried as
	// written. The control for arm 3.
	g := grant()
	lit := types.CapabilityScope{Include: []string{string(client.RemotePeerID())}}
	g.Peers = &lit
	got, st, fail = derive(base+"/peers-literal", g)
	if fail != nil {
		return *fail
	}
	if st != 0 {
		return FailCheck(fmt.Sprintf("control: define of a role whose grant names peers [the serving peer's id] answered %d, want 200: a literal peer id is readable and admitted, so arm 3's refusal cannot be told from a refusal of every peers scope (%s)", st, refRoleTemplateDims))
	}
	if got.Peers == nil || !slices.Equal(got.Peers.Include, lit.Include) {
		var gp []string
		if got.Peers != nil {
			gp = got.Peers.Include
		}
		return FailCheck(fmt.Sprintf("peers %v, want %v as written (%s)", gp, lit.Include, refRoleTemplateDims))
	}

	// Arm 3: peers [{peer_id}]. Copied as written (§5.2), "{peer_id}" is
	// neither "*" nor a peer id, so the grant is unreadable (core §3.6), and
	// define judges readability before RL2 (ROLE Am. 3 §10.3): 400
	// invalid_request at every definer, "*" included (arch -20-c).
	g = grant()
	tmpl := types.CapabilityScope{Include: []string{"{peer_id}"}}
	g.Peers = &tmpl
	st, code, err := roleDefineCode(ctx, client, base+"/peers", "dims", g)
	if err != nil {
		return FailCheck("define the peers-templated role: " + err.Error())
	}
	if st != 400 || code != "invalid_request" {
		return FailCheck(fmt.Sprintf("define of a role whose grant names peers [{peer_id}] answered %d %q, want 400 invalid_request: the grant is unreadable (core §3.6), judged before RL2 so 403 is kept for real excess (ROLE Am. 3 §10.3; %s)", st, code, refRoleTemplateDims))
	}
	return PassCheck("handlers and resources substituted, operations as written; a literal peer id in peers is admitted as written; peers [{peer_id}] is refused 400 invalid_request")
}

// probeRoleDefineReadable1 drives ROLE-DEFINE-READABLE-1 (ROLE Am. 3 §10.4):
// define judges each proposed grant readable before RL2, and writes nothing
// on a refusal. The caller is the harness, whose capability covers *, so a
// 403 here says it lacks an authority it holds.
func probeRoleDefineReadable1(ctx context.Context, client *PeerClient) CheckOutcome {
	sdk := rolesdk.NewClient(client)
	roleCtx, name := "validate/role-define-readable-1/"+roleDraftNonce(), "r"
	p := client.IdentityEntity().ContentHash
	st, _, err := sdk.Define(ctx, roleCtx, name, []types.GrantEntry{roleTreeGetGrant(client, roleCtx)}, nil)
	if err != nil {
		return FailCheck("define: " + err.Error())
	}
	if st == 404 {
		return SkipCheck("not applicable: this peer serves no system/role (" + refRoleDefineReadable1 + ")")
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("setup: define answered %d", st))
	}
	if st, _, err := sdk.Assign(ctx, roleCtx, p, name); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("setup: assign P answered %d (%v)", st, err))
	}
	state := func() (def, link hash.Hash, err error) {
		d, _, err := client.TreeGet(ctx, role.RoleDefinitionPath(roleCtx, name))
		if err != nil {
			return def, link, err
		}
		l, _, err := client.TreeGet(ctx, role.DerivedTokenLinkPath(roleCtx, p, name))
		return d.ContentHash, l.ContentHash, err
	}
	def0, link0, err := state()
	if err != nil {
		return FailCheck("setup: read the definition and P's token link: " + err.Error())
	}
	withPeers := func(v string) types.GrantEntry {
		g := roleTreeGetGrant(client, roleCtx)
		g.Peers = &types.CapabilityScope{Include: []string{v}}
		return g
	}
	st, code, err := roleDefineCode(ctx, client, roleCtx, name, withPeers("{peer_id}"))
	if err != nil {
		return FailCheck("define the peers-templated grant: " + err.Error())
	}
	if st != 400 || code != "invalid_request" {
		return FailCheck(fmt.Sprintf("define of a grant whose peers is [{peer_id}], by a caller covering *, answered %d %q; want 400 invalid_request: the grant is unreadable (core §3.6), judged before RL2, so 403 scope_exceeds_authority is kept for real excess (%s)", st, code, refRoleDefineReadable1))
	}
	if def, link, err := state(); err != nil || def != def0 || link != link0 {
		return FailCheck(fmt.Sprintf("after the refusal the definition is %s (was %s) and P's token link %s (was %s) (%v): a refused define writes nothing", def, def0, link, link0, err))
	}

	// Control: a literal peer id is readable, admitted, and carried.
	lit := string(client.RemotePeerID())
	st, code, err = roleDefineCode(ctx, client, roleCtx, name, withPeers(lit))
	if err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("control: define with peers [the serving peer's id] answered %d %q (%v); want 200: a literal peer id is readable (§10.1), so the refusal above cannot be told from a refusal of every peers scope", st, code, err))
	}
	_, link1, err := state()
	if err != nil || link1 == link0 {
		return FailCheck(fmt.Sprintf("control: P's token link is %s after the redefinition (was %s, %v); want a re-derived token", link1, link0, err))
	}
	linkEnt, _, err := client.TreeGet(ctx, role.DerivedTokenLinkPath(roleCtx, p, name))
	if err != nil {
		return FailCheck("control: read P's token link: " + err.Error())
	}
	ld, err := types.RoleDerivedTokenLinkDataFromEntity(linkEnt)
	if err != nil {
		return FailCheck("control: decode P's token link: " + err.Error())
	}
	tokEnt, _, err := client.TreeGet(ctx, role.RoleDerivedTokenPath(roleCtx, p, ld.TokenHash))
	if err != nil {
		return FailCheck("control: read P's re-derived token: " + err.Error())
	}
	tok, err := types.CapabilityTokenDataFromEntity(tokEnt)
	if err != nil || len(tok.Grants) != 1 || tok.Grants[0].Peers == nil || !slices.Equal(tok.Grants[0].Peers.Include, []string{lit}) {
		return FailCheck(fmt.Sprintf("control: P's re-derived token carries grants %+v (%v); want one grant with peers [%s] as written", tok.Grants, err, lit))
	}
	return PassCheck("peers [{peer_id}] at a caller covering *: 400 invalid_request, nothing written; peers [a literal id]: 200, carried as written in P's re-derived token")
}

// roleDefineCode sends system/role:define for one grant and answers the
// status and, on a refusal, its error code (the role SDK returns the status
// only).
func roleDefineCode(ctx context.Context, client *PeerClient, roleCtx, name string, g types.GrantEntry) (uint, string, error) {
	params, err := types.RoleDefineRequestData{Grants: []types.GrantEntry{g}}.ToEntity()
	if err != nil {
		return 0, "", err
	}
	env, _, err := client.SendExecute(ctx, fmt.Sprintf("entity://%s/system/role", client.RemotePeerID()), "define", params,
		&types.ResourceTarget{Targets: []string{role.RoleDefinitionPath(roleCtx, name)}})
	if err != nil {
		return 0, "", err
	}
	st, code, _, err := extractStatusAndCode(env)
	return st, code, err
}
