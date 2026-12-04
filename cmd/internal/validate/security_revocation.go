package validate

import (
	"context"
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/entity"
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
// connection cap, presenting chain (tok's links and their signatures): a
// target that does not resolve here is 404 target_unresolved (core rev 10
// S-7). ok=false with a reason when the peer refused the revoke itself (the
// probe is then unmeasured, not passed).
func revokeAtPeer(client *PeerClient, tok hash.Hash, chain map[hash.Hash]entity.Entity) (bool, string) {
	params, err := (types.CapabilityRevokeRequestData{Token: tok, Reason: "validate-peer K-23"}).ToEntity()
	if err != nil {
		return false, "build revoke-request: " + err.Error()
	}
	uri := fmt.Sprintf("entity://%s/system/capability", client.RemotePeerID())
	respEnv, _, err := client.SendExecuteWithIncluded(context.Background(), uri, "revoke", params, nil, chain)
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
	if ok, why := revokeAtPeer(client, chain.links[revokeIdx], chain.included); !ok {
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

// probeRevocationMarkerUnregisterRefused — K-23's second write path (core rev
// 5, keystone's C-1): the reservation binds every write path, not one
// handler. system/handler:unregister unbinds paths derived from the caller's
// pattern; one landing on the revocation marker deleted it at every M1 peer
// while the tree:put row above passed. With the intermediate link's marker in
// place, an unregister aimed at it MUST be refused and the chain MUST stay
// denied. Any refusal status passes — what is asserted is the marker.
func probeRevocationMarkerUnregisterRefused(client *PeerClient, chain selfChain) CheckOutcome {
	if len(chain.links) == 0 {
		return SkipCheck("no revoked chain from revocation_intermediate_link_denied")
	}
	// Precondition: the chain IS revoked here. Without it a refused
	// unregister and a live chain would read as the marker being deleted.
	if pre, err := executeWithSelfChain(client, chain, serverTreeURI(client), "get", admitResource()); err != nil {
		return FailCheck("build: " + err.Error())
	} else if still := denyOutcome(client, pre, "precondition: the revoked chain before unregister", false); still.Severity != Pass {
		return FailCheck("blocked: the chain is not revoked at this peer (revocation_intermediate_link_denied), so a marker deletion cannot be measured")
	}
	markerPath := capability.RevocationPathFor(chain.links[0])
	emptyParams, err := buildAnyParams(map[string]interface{}{})
	if err != nil {
		return FailCheck("build params: " + err.Error())
	}
	uri := fmt.Sprintf("entity://%s/system/handler", client.RemotePeerID())
	resource := &types.ResourceTarget{Targets: []string{"system/handler/" + markerPath}}
	respEnv, _, err := client.SendExecute(context.Background(), uri, "unregister", emptyParams, resource)
	if err != nil {
		return FailCheck("send unregister: " + err.Error())
	}
	status, code, _, _ := extractStatusAndCode(respEnv)
	if status >= 200 && status < 300 {
		return FailCheck(fmt.Sprintf("system/handler:unregister aimed at the revocation marker %s was ACCEPTED (%d) — the reservation binds every write path, not only tree:put", markerPath, status))
	}
	after, err := executeWithSelfChain(client, chain, serverTreeURI(client), "get", admitResource())
	if err != nil {
		return FailCheck("build: " + err.Error())
	}
	if still := denyOutcome(client, after, "the chain after the refused unregister", false); still.Severity != Pass {
		return FailCheck(fmt.Sprintf("unregister was answered %d/%q yet the chain is live again: %s", status, code, still.Message))
	}
	return PassCheck(fmt.Sprintf("unregister aimed at the marker refused (%d/%q); the token stays revoked", status, code))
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
	ref := "V7 §6.2 Authorization on `revoke` case (b), core post-0.8.3.25 rev 4 S-7 (K-23)"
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
	uri := fmt.Sprintf("entity://%s/system/capability", client.RemotePeerID())

	// Rev 3's carriage — the revoker presents its OWN capability (L0, which
	// covers only tree:get) — is case (a) under rev 4, and L0 does not cover
	// revoke. It MUST be refused, and must revoke nothing.
	viaL0 := selfChain{links: chain.links[:1], included: chain.included}
	rev3Env, err := executeWithSelfChainParams(client, viaL0, uri, "revoke", params, nil)
	if err != nil {
		return FailCheck("build rev-3-form revoke: " + err.Error())
	}
	respEnv, _, err := client.SendRawEnvelope(rev3Env)
	if err != nil {
		return FailCheck("send rev-3-form revoke: " + err.Error())
	}
	if status, code, _, _ := extractStatusAndCode(respEnv); status != 403 {
		return FailCheck(fmt.Sprintf("%s: a revoke presenting the revoker's own capability (L0, no revoke scope) was answered %d/%q — under rev 4 that is case (a) and MUST be 403; case (b) carries the TARGET as `capability` (%s)", name, status, code, ref))
	}
	if ctl := admitOutcome(client, before, "K-23(b): the chain after a refused case-(a) revoke"); ctl.Severity != Pass {
		return FailCheck("the refused case-(a) revoke revoked the chain anyway: " + ctl.Message)
	}

	// Rev 4's carriage: `capability` IS the target (L1), whose granter is the
	// author. No revoke capability is held, and none is needed.
	revokeEnv, err := executeWithSelfChainParams(client, chain, uri, "revoke", params, nil)
	if err != nil {
		return FailCheck("build revoke: " + err.Error())
	}
	respEnv, _, err = client.SendRawEnvelope(revokeEnv)
	if err != nil {
		return FailCheck("send revoke: " + err.Error())
	}
	status, code, _, _ := extractStatusAndCode(respEnv)
	if status != 200 {
		return FailCheck(fmt.Sprintf("%s: the granter of L1 revoking it with `capability` = L1 (no revoke capability) was answered %d/%q — S-7 case (b) admits a granter at or above the target (%s)", name, status, code, ref))
	}
	after, err := executeWithSelfChain(client, chain, serverTreeURI(client), "get", admitResource())
	if err != nil {
		return FailCheck("build: " + err.Error())
	}
	return toOutcome(withCheck(denyOutcome(client, after,
		"the chain through L1 after its granter revoked it under case (b)", false), name, ref))
}

// probeGranterRevokesExpiredLink (core rev 4 S-7): case (b) checks the
// target's chain by signature and root, NOT its expiry — revoking a dead link
// is harmless. A granter revoking its own expired link is answered 200.
func probeGranterRevokesExpiredLink(client *PeerClient) CheckOutcome {
	const name = "revocation_by_granter_of_expired_link"
	ref := "V7 §6.2 Authorization on `revoke` case (b), core post-0.8.3.25 rev 4 S-7 (K-23): the target's expiry is not checked"
	caps := validChainCaps(nil, 2)
	past := uint64(time.Now().Add(-10 * time.Minute).UnixMilli())
	caps[1].expiresAt = &past
	chain, err := mintSelfChain(client, caps)
	if err != nil {
		return FailCheck("mint chain: " + err.Error())
	}
	params, err := (types.CapabilityRevokeRequestData{Token: chain.links[1], Reason: "validate-peer K-23(b) expired"}).ToEntity()
	if err != nil {
		return FailCheck("build revoke-request: " + err.Error())
	}
	uri := fmt.Sprintf("entity://%s/system/capability", client.RemotePeerID())
	env, err := executeWithSelfChainParams(client, chain, uri, "revoke", params, nil)
	if err != nil {
		return FailCheck("build revoke: " + err.Error())
	}
	respEnv, _, err := client.SendRawEnvelope(env)
	if err != nil {
		return FailCheck("send revoke: " + err.Error())
	}
	status, code, _, _ := extractStatusAndCode(respEnv)
	if status == 200 {
		return PassCheck("a granter's case-(b) revoke of its own EXPIRED link was answered 200 (" + ref + ")")
	}
	return FailCheck(fmt.Sprintf("%s: a granter's case-(b) revoke of its own expired link was answered %d/%q — rev 4 does not check the target's expiry (%s)", name, status, code, ref))
}

// probeHolderRevokesOwnToken — K-23 rev 5 (S-7, Q-31): a holder presenting
// its own token to revoke it — the request has case (b)'s form, but the holder
// granted no link on the token's chain — is decided as case (a): authorized by
// the token's own scope, as landed §6.2 allows, and answered 200. The token is
// a fresh identity's connection capability (granted by the peer, so the
// holder is a granter of nothing on it); revoking it ends that identity's
// authority and nobody else's. A connection cap that does not cover revoke
// cannot drive the row, which is then unmeasured.
func probeHolderRevokesOwnToken(ctx context.Context, client *PeerClient) CheckOutcome {
	ref := "V7 §6.2 Authorization on `revoke`, core post-0.8.3.25 rev 5 S-7 (K-23): case (b)'s form decided as case (a)"
	holder, err := NewPeerClient(client.Addr())
	if err != nil {
		return FailCheck("create holder client: " + err.Error())
	}
	defer holder.Close()
	if err := holder.Connect(ctx); err != nil {
		return FailCheck("holder connect: " + err.Error())
	}
	for _, ch := range holder.PerformHandshake(ctx) {
		if ch.Severity == Fail {
			return FailCheck("holder handshake: " + ch.Message)
		}
	}
	tok := holder.CapEntity()
	params, err := (types.CapabilityRevokeRequestData{Token: tok.ContentHash, Reason: "validate-peer K-23 rev 5 holder"}).ToEntity()
	if err != nil {
		return FailCheck("build revoke-request: " + err.Error())
	}
	uri := fmt.Sprintf("entity://%s/system/capability", client.RemotePeerID())
	respEnv, _, err := holder.SendExecute(ctx, uri, "revoke", params, nil)
	if err != nil {
		return FailCheck("send revoke: " + err.Error())
	}
	status, code, _, _ := extractStatusAndCode(respEnv)
	if status == 403 && !holder.GrantsAllow("system/capability") {
		return SkipCheck(fmt.Sprintf("a fresh identity's connection capability does not cover system/capability (revoke answered %d/%q), so case (a) cannot authorize it here", status, code))
	}
	if status != 200 {
		return FailCheck(fmt.Sprintf("the holder revoking its own token with that token was answered %d/%q — rev 5 decides it as case (a) when case (b)'s predicate does not hold (%s)", status, code, ref))
	}
	gp, gr, err := buildSimpleGetParams()
	if err != nil {
		return FailCheck("build get: " + err.Error())
	}
	after, _, err := holder.SendExecute(ctx, serverTreeURI(holder), "get", gp, gr)
	if err != nil {
		return PassCheck("revoke answered 200 and the holder's session ended: " + err.Error())
	}
	if s, c, _, _ := extractStatusAndCode(after); s >= 200 && s < 300 {
		return FailCheck(fmt.Sprintf("revoke answered 200 but the revoked token still authorizes (%d/%q) — an accepted revocation that changed nothing", s, c))
	}
	return PassCheck("the holder's revoke of its own token answered 200 (case (a)), and the token no longer authorizes")
}

// probeGranterRevokesWidenedLink — K-23 rev 5 (S-7, Q-32): case (b) checks the
// target's chain by signature, linkage and root only — not attenuation. A
// link that WIDENS its parent never authorizes use, and its granter can still
// revoke it: refusing to revoke a malformed link is the one outcome that keeps
// it alive.
func probeGranterRevokesWidenedLink(client *PeerClient) CheckOutcome {
	ref := "V7 §6.2 Authorization on `revoke` case (b), core post-0.8.3.25 rev 5 S-7 (K-23): attenuation is not checked"
	caps := validChainCaps(nil, 2)
	caps[1].grant = types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"*"}},
		Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
	}
	chain, err := mintSelfChain(client, caps)
	if err != nil {
		return FailCheck("mint chain: " + err.Error())
	}
	use, err := executeWithSelfChain(client, chain, serverTreeURI(client), "get", admitResource())
	if err != nil {
		return FailCheck("build: " + err.Error())
	}
	if refused := denyOutcome(client, use, "control: the widened link must not authorize use", false); refused.Severity != Pass {
		return FailCheck("control failed — a link wider than its parent was admitted for use, so this row measures nothing: " + refused.Message)
	}
	params, err := (types.CapabilityRevokeRequestData{Token: chain.links[1], Reason: "validate-peer K-23 rev 5 widened"}).ToEntity()
	if err != nil {
		return FailCheck("build revoke-request: " + err.Error())
	}
	uri := fmt.Sprintf("entity://%s/system/capability", client.RemotePeerID())
	env, err := executeWithSelfChainParams(client, chain, uri, "revoke", params, nil)
	if err != nil {
		return FailCheck("build revoke: " + err.Error())
	}
	respEnv, _, err := client.SendRawEnvelope(env)
	if err != nil {
		return FailCheck("send revoke: " + err.Error())
	}
	status, code, _, _ := extractStatusAndCode(respEnv)
	if status != 200 {
		return FailCheck(fmt.Sprintf("the granter's case-(b) revoke of a link that widened its parent was answered %d/%q — rev 5 checks signatures, linkage and root only (%s)", status, code, ref))
	}
	return PassCheck("a granter's case-(b) revoke of a widened link answered 200 (" + ref + ")")
}
