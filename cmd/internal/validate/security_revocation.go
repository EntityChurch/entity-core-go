package validate

import (
	"context"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// K-23 — core post-0.8.3.25 rev 2 S-7: a chain is revoked if ANY link is, and
// the revocation set is grow-only.
//
// Before S-7, §5.1 is_revoked read only the ROOT's marker while §6.2 `revoke`
// writes its marker at the revoked token's own hash, so revoking a delegated
// or intermediate token changed nothing. Each probe presents the SAME minted
// chain twice under fresh request_ids: first it must be admitted (the positive
// control — without it a deny-everything peer passes), then a link is revoked
// at the peer, then it must be denied.
const k23Ref = "V7 §5.1/§6.2 (is_revoked, revoke) as amended by core post-0.8.3.25 rev 2 S-7 (K-23)"

// revokeAtPeer revokes tok through system/capability:revoke on the
// connection cap. ok=false with a reason when the peer refused the revoke
// itself (the probe is then unmeasured, not passed).
func revokeAtPeer(client *PeerClient, tok hash.Hash) (bool, string) {
	params, err := (types.CapabilityRevokeRequestData{Token: tok, Reason: "validate-peer K-23"}).ToEntity()
	if err != nil {
		return false, "build revoke-request: " + err.Error()
	}
	uri := fmt.Sprintf("entity://%s/system/capability", client.RemotePeerID())
	respEnv, _, err := client.SendExecute(context.Background(), uri, "revoke", params, nil)
	if err != nil {
		return false, "send revoke: " + err.Error()
	}
	rd, err := types.ExecuteResponseDataFromEntity(respEnv.Root)
	if err != nil {
		return false, "decode revoke response: " + err.Error()
	}
	if rd.Status != 200 {
		return false, fmt.Sprintf("revoke returned %d — the connection cap must cover system/capability:revoke", rd.Status)
	}
	return true, ""
}

// probeRevokedLinkDenied mints a 2-link self chain (connection cap → L0 → L1),
// proves it is admitted, revokes links[revokeIdx] at the peer, and requires the
// same chain to be denied on a fresh request. Returns the chain for follow-on
// probes.
func probeRevokedLinkDenied(client *PeerClient, name string, revokeIdx int, what string) (CheckOutcome, selfChain) {
	chain, err := mintSelfChain(client, validChainCaps(nil, 2))
	if err != nil {
		return FailCheck("mint chain: " + err.Error()), selfChain{}
	}
	before, err := executeWithSelfChain(client, chain, serverTreeURI(client), "get", admitResource())
	if err != nil {
		return FailCheck("build: " + err.Error()), chain
	}
	if ctl := admitOutcome(client, before, "K-23 positive control: the 2-link chain before any revocation"); ctl.Severity != Pass {
		return FailCheck("positive control failed, so the revocation arm cannot discriminate: " + ctl.Message), chain
	}
	if ok, why := revokeAtPeer(client, chain.links[revokeIdx]); !ok {
		return SkipCheck(why), chain
	}
	after, err := executeWithSelfChain(client, chain, serverTreeURI(client), "get", admitResource())
	if err != nil {
		return FailCheck("build: " + err.Error()), chain
	}
	return toOutcome(withCheck(denyOutcome(client, after,
		"the same chain after revoking its "+what+" token (a root-only is_revoked admits it)", false), name, k23Ref)), chain
}

// probeRevocationMarkerDeleteRefused: with a marker in place for chain's
// intermediate link, a tree:put delete of that marker MUST be refused (403
// permission_denied, for every caller) and the chain MUST stay denied.
func probeRevocationMarkerDeleteRefused(client *PeerClient, chain selfChain) CheckOutcome {
	if len(chain.links) == 0 {
		return SkipCheck("no revoked chain from revocation_intermediate_link_denied")
	}
	markerPath := capability.RevocationPathFor(chain.links[0])
	params, resource, err := tree.CreatePutRequest(markerPath, nil)
	if err != nil {
		return FailCheck("build delete: " + err.Error())
	}
	uri := fmt.Sprintf("entity://%s/system/tree", client.RemotePeerID())
	respEnv, _, err := client.SendExecute(context.Background(), uri, "put", params, resource)
	if err != nil {
		return FailCheck("send delete: " + err.Error())
	}
	rd, err := types.ExecuteResponseDataFromEntity(respEnv.Root)
	if err != nil {
		return FailCheck("decode delete response: " + err.Error())
	}
	if rd.Status >= 200 && rd.Status < 300 {
		return FailCheck(fmt.Sprintf("tree:put delete of the revocation marker at %s was ACCEPTED (%d) — deleting a marker un-revokes; the set MUST be grow-only", markerPath, rd.Status))
	}
	after, err := executeWithSelfChain(client, chain, serverTreeURI(client), "get", admitResource())
	if err != nil {
		return FailCheck("build: " + err.Error())
	}
	if still := denyOutcome(client, after, "the chain after the refused marker delete", false); still.Severity != Pass {
		return FailCheck("marker delete was answered " + fmt.Sprint(rd.Status) + " yet the chain is live again: " + still.Message)
	}
	_, code, _, _ := extractStatusAndCode(respEnv)
	if rd.Status != 403 || code != "permission_denied" {
		return WarnCheck(fmt.Sprintf("marker delete refused and the token stays revoked, but answered %d/%q; S-7 names 403 permission_denied", rd.Status, code))
	}
	return PassCheck("marker delete refused 403 permission_denied; the token stays revoked")
}

// probeGranterRevokesWithoutRevokeCap — K-23's rev 3 arm (S-7 case (b)): a
// delegator can revoke what it granted without holding any revoke capability.
// Before rev 3 a delegator B that granted C a link under A's root held no
// revoke authority at A — the only verifier of that chain — so B could not
// withdraw its own grant.
//
// The probe mints conn→L0→L1 (both links granted by us, both covering only
// tree:get), proves the chain is admitted, then revokes L1 presenting the
// 1-link chain {L0} — a capability that does NOT cover
// system/capability:revoke, so only case (b) can admit it. PASS requires the
// revoke accepted AND the chain through L1 denied afterwards (an accepted
// revoke that changed nothing is the fail-open this row exists for).
func probeGranterRevokesWithoutRevokeCap(client *PeerClient) CheckOutcome {
	const name = "revocation_by_granter_without_revoke_cap"
	ref := "V7 §6.2 Authorization on `revoke` case (b), core post-0.8.3.25 rev 3 S-7 (K-23)"
	chain, err := mintSelfChain(client, validChainCaps(nil, 2))
	if err != nil {
		return FailCheck("mint chain: " + err.Error())
	}
	before, err := executeWithSelfChain(client, chain, serverTreeURI(client), "get", admitResource())
	if err != nil {
		return FailCheck("build: " + err.Error())
	}
	if ctl := admitOutcome(client, before, "K-23(b) positive control: the 2-link chain before any revocation"); ctl.Severity != Pass {
		return FailCheck("positive control failed, so the revocation arm cannot discriminate: " + ctl.Message)
	}
	params, err := (types.CapabilityRevokeRequestData{Token: chain.links[1], Reason: "validate-peer K-23(b)"}).ToEntity()
	if err != nil {
		return FailCheck("build revoke-request: " + err.Error())
	}
	viaL0 := selfChain{links: chain.links[:1], included: chain.included}
	uri := fmt.Sprintf("entity://%s/system/capability", client.RemotePeerID())
	revokeEnv, err := executeWithSelfChainParams(client, viaL0, uri, "revoke", params, nil)
	if err != nil {
		return FailCheck("build revoke: " + err.Error())
	}
	respEnv, _, err := client.SendRawEnvelope(revokeEnv)
	if err != nil {
		return FailCheck("send revoke: " + err.Error())
	}
	status, code, _, _ := extractStatusAndCode(respEnv)
	if status != 200 {
		return FailCheck(fmt.Sprintf("%s: the granter of L1 revoking it while presenting L0 (no revoke capability) was answered %d/%q — S-7 case (b) admits a granter on the target's chain without one (%s)", name, status, code, ref))
	}
	after, err := executeWithSelfChain(client, chain, serverTreeURI(client), "get", admitResource())
	if err != nil {
		return FailCheck("build: " + err.Error())
	}
	return toOutcome(withCheck(denyOutcome(client, after,
		"the chain through L1 after its granter revoked it under case (b)", false), name, ref))
}
