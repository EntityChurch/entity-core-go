package validate

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"

	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/role"
)

const (
	rowCaveatMint9 = "caveat_mint_role_define_under_a_denying_chain_refuses_before_its_first_write"
	refCaveatMint9 = "core PROPOSAL-POST-0.8.4-N Am. 2, its row CAVEAT-MINT-9 (ENTITY-CORE-PROTOCOL §6.2 Mints at a caller's request rule 4; EXTENSION-ROLE §8.2) — system/role:define under a leaf carrying {no_delegation: true} answers 403 capability_denied and writes no definition: its cascade mints at the caller's request, and a denial read from the presented chain belongs to the request, not to any one assignee, so it is refused before the first write, with no assignee yet. Control: the same define under the same leaf without delegation_caveats answers 200 and the definition is bound. Not applicable where the deployment grants no policy covering define"
)

// caveatRoleDefine authorizes system/role:define on every role definition,
// for CAVEAT-MINT-9.
func caveatRoleDefine() types.GrantEntry {
	return types.GrantEntry{Handlers: types.CapabilityScope{Include: []string{"system/role"}}, Resources: types.CapabilityScope{Include: []string{"/*/system/role/*"}}, Operations: types.CapabilityScope{Include: []string{"define"}}}
}

// define sends system/role:define for a fresh role under ch, with one grant
// the leaf covers (tree get), and reports the answer and whether the
// definition is bound afterwards.
func (rig *caveatRig) define(ch selfChain, roleCtx string) (uint, string, bool, error) {
	path := role.RoleDefinitionPath(roleCtx, "caveat-mint-9")
	params, err := types.RoleDefineRequestData{Grants: []types.GrantEntry{treeGetGrant("/" + string(rig.f.RemotePeerID()) + "/shared/" + roleCtx + "/*")}}.ToEntity()
	if err != nil {
		return 0, "", false, err
	}
	env, err := executeWithSelfChainParams(rig.f, ch, fmt.Sprintf("entity://%s/system/role", rig.f.RemotePeerID()), "define", params, &types.ResourceTarget{Targets: []string{path}})
	if err != nil {
		return 0, "", false, err
	}
	st, code, _, err := statusCode(rig.f, env)
	if err != nil {
		return st, code, false, err
	}
	bound, err := boundAt(rig, path)
	return st, code, bound, err
}

// boundAt reads path as the harness: bound on 200, unbound on 404 only. Any
// other answer is an error, never "not written".
func boundAt(rig *caveatRig, path string) (bool, error) {
	_, _, err := rig.admin.TreeGet(rig.ctx, path)
	switch {
	case err == nil:
		return true, nil
	case strings.Contains(err.Error(), "tree get status 404"):
		return false, nil
	}
	return false, fmt.Errorf("read %s: %w", path, err)
}

func probeCaveatMint9(rig *caveatRig) CheckOutcome {
	link := func(cav *types.DelegationCaveats) chainCap {
		return chainCap{grant: caveatRoleDefine(), extra: []types.GrantEntry{caveatRead()}, caveats: cav}
	}
	ctl, err := rig.chain(link(nil))
	if err != nil {
		return FailCheck("mint the control leaf: " + err.Error())
	}
	nb := make([]byte, 6)
	if _, err := rand.Read(nb); err != nil {
		return FailCheck("nonce: " + err.Error())
	}
	nonce := hex.EncodeToString(nb)
	st, code, bound, err := rig.define(ctl, "cm9-ctl-"+nonce)
	if err != nil {
		return FailCheck("control: send: " + err.Error())
	}
	if st == 404 && code == "handler_not_found" {
		return SkipCheck("not applicable: this peer serves no system/role (" + refCaveatMint9 + ")")
	}
	if st != 200 || !bound {
		return FailCheck(fmt.Sprintf("control: define under the same leaf without delegation_caveats answered %d/%q (definition bound: %v), want 200 and bound — the refusal arm cannot be attributed to the caveat (%s)", st, code, bound, refCaveatMint9))
	}
	yes := true
	ch, err := rig.chain(link(&types.DelegationCaveats{NoDelegation: &yes}))
	if err != nil {
		return FailCheck("mint the leaf: " + err.Error())
	}
	st, code, bound, err = rig.define(ch, "cm9-"+nonce)
	if err != nil {
		return FailCheck("send: " + err.Error())
	}
	if st != 403 || code != "capability_denied" {
		return FailCheck(fmt.Sprintf("define under a leaf carrying no_delegation answered %d/%q, want 403/\"capability_denied\": its cascade mints at the caller's request, and the chain's denial belongs to the request (%s)", st, code, refCaveatMint9))
	}
	if bound {
		return FailCheck("define under a leaf carrying no_delegation was refused and still wrote the definition: it refuses before its first write (" + refCaveatMint9 + ")")
	}
	return PassCheck("under no_delegation: 403 capability_denied, no definition written; control (no caveats): 200, bound")
}
