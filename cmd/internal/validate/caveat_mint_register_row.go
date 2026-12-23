package validate

import (
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/types"
)

// register's rule-4 refusal (ENTITY-CORE-PROTOCOL 0.8.4.18 §6.2, register's
// pseudocode: carried.denied and a non-empty grant_scope is 403, before rule
// 1). CAVEAT-MINT-8 ① drives register only under an admitted chain, so no row
// reached this line (keystone K-21a-1: removing it turned nothing red).
const (
	rowCaveatMintRegister = "caveat_mint_register_under_no_delegation_refused"
	refCaveatMintRegister = "ENTITY-CORE-PROTOCOL 0.8.4.18 §6.2 register (carried = mint_caveats(chain_of(presented)); carried.denied and grant_scope not empty → 403 capability_denied) and Mints at a caller's request rule 4 — register of a handler whose grant scope the presented leaf covers, under a leaf carrying {no_delegation: true}, is 403 capability_denied and writes nothing at the pattern, at system/handler/{pattern} or at system/capability/grants/{pattern}. Control: the same leaf with an empty requested_scope answers 200, since an empty grant passes nothing on; second control: the same register under the leaf without delegation_caveats answers 200"
)

func probeCaveatMintRegister(rig *caveatRig) CheckOutcome {
	stamp := fmt.Sprintf("%d", time.Now().UnixNano())
	peerID := string(rig.admin.RemotePeerID())
	scope := []types.GrantEntry{treeGetGrant("system/type/*")}
	leaf := func(cav *types.DelegationCaveats) (selfChain, error) {
		return rig.chain(chainCap{grant: caveatDispatch(), extra: []types.GrantEntry{caveatRead(), caveatRegister()}, caveats: cav})
	}

	ctl, err := leaf(nil)
	if err != nil {
		return FailCheck("mint the control leaf: " + err.Error())
	}
	pCtl := "app/caveat-mint-register-ctl-" + stamp
	if st, code, _, err := s15Register(rig.f, ctl, pCtl, scope); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("control: register under the same leaf without delegation_caveats answered %d/%q (%v), want 200 — the refusal arm cannot be attributed to the caveat (%s)", st, code, err, refCaveatMintRegister))
	}
	_ = unregisterHandler(rig.ctx, rig.admin, peerID, pCtl)

	yes := true
	deny, err := leaf(&types.DelegationCaveats{NoDelegation: &yes})
	if err != nil {
		return FailCheck("mint the leaf: " + err.Error())
	}
	p := "app/caveat-mint-register-" + stamp
	st, code, _, err := s15Register(rig.f, deny, p, scope)
	if err != nil {
		return FailCheck("send: " + err.Error())
	}
	if st != 403 || code != "capability_denied" {
		if st == 200 {
			_ = unregisterHandler(rig.ctx, rig.admin, peerID, p)
		}
		return FailCheck(fmt.Sprintf("register of a non-empty grant scope under a leaf carrying no_delegation answered %d/%q, want 403/\"capability_denied\": the chain denies the mint (%s)", st, code, refCaveatMintRegister))
	}
	for _, at := range []string{p, "system/handler/" + p, "system/capability/grants/" + p} {
		ent, err := treeGetEntityIfBound(rig.ctx, rig.admin, at)
		if err != nil {
			return FailCheck(fmt.Sprintf("%s cannot be read after the refusal, so \"nothing written\" is not measured: %v", at, err))
		}
		if ent != nil {
			return FailCheck(fmt.Sprintf("the refused register bound a %s at %s: a refused register writes nothing (%s)", ent.Type, at, refCaveatMintRegister))
		}
	}

	pEmpty := "app/caveat-mint-register-empty-" + stamp
	if st, code, _, err := s15Register(rig.f, deny, pEmpty, nil); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("control: register with an empty requested_scope under the same no_delegation leaf answered %d/%q (%v), want 200 — an empty grant passes nothing on, so the chain's denial does not refuse it (%s)", st, code, err, refCaveatMintRegister))
	}
	_ = unregisterHandler(rig.ctx, rig.admin, peerID, pEmpty)

	return PassCheck("under no_delegation: 403 capability_denied, nothing at the pattern, its interface or its grant; empty scope under the same leaf: 200; no caveats: 200")
}
