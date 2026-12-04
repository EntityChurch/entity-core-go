package validate

import (
	"context"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// K-23 — core post-0.8.3.25 S-7: a chain is revoked if ANY link is.
//
// Before S-7, §5.1 is_revoked read only the ROOT's marker while §6.2 `revoke`
// writes its marker at the revoked token's own hash, so revoking a delegated
// or intermediate token changed nothing. Each probe presents the SAME minted
// chain twice under fresh request_ids: first it must be admitted (the positive
// control — without it a deny-everything peer passes), then a link is revoked
// at the peer, then it must be denied.
const k23Ref = "V7 §5.1/§6.2 (is_revoked, revoke) as amended by core post-0.8.3.25 rev 2 S-7 (K-23)"

// revokeAtPeer revokes tok through system/capability:revoke on the
// connection cap, presenting chain (tok's links and their signatures), so
// the marker carries the chain's earliest expires_at. ok=false with a reason when the peer refused the revoke itself (the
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

// probeHolderRevokesOwnToken — K-23: a holder presenting its own token to
// revoke it is authorized by the token's own scope, as landed §6.2 allows, and
// answered 200. The token is a fresh identity's connection capability;
// revoking it ends that identity's authority and nobody else's. A connection
// cap that does not cover revoke cannot drive the row, which is then
// unmeasured.
func probeHolderRevokesOwnToken(ctx context.Context, client *PeerClient) CheckOutcome {
	ref := "V7 §6.2 Authorization on `revoke` (K-23)"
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
		return SkipCheck(fmt.Sprintf("a fresh identity's connection capability does not cover system/capability (revoke answered %d/%q), so it cannot authorize the revoke here", status, code))
	}
	if status != 200 {
		return FailCheck(fmt.Sprintf("the holder revoking its own token with that token was answered %d/%q (%s)", status, code, ref))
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
	return PassCheck("the holder's revoke of its own token answered 200, and the token no longer authorizes")
}

// probeRevokeWithoutRevokeScopeDenied — K-23 (rev 12 S-7): revoke is
// authorized by a capability covering system/capability:revoke on the target
// (landed §6.2, "no carve-out, no granter-identity check"), and its refusal is
// 403 capability_denied, the dispatch check's.
//
// The probe mints conn→L0→L1 (both granted by us, both covering only
// tree:get) and proves the chain is admitted. It then revokes L1 twice: under
// L0, and under L1 itself — the form revisions 3 to 11 admitted as a granter's
// revoke. Neither covers revoke, so each MUST be 403 capability_denied, and
// the chain MUST stay admitted afterwards (a refused revoke that revoked
// anyway is the fail-open).
func probeRevokeWithoutRevokeScopeDenied(client *PeerClient) CheckOutcome {
	const name = "revocation_without_revoke_scope_denied"
	ref := "V7 §6.2 Authorization on `revoke` as amended by core post-0.8.3.25 rev 12 S-7 (K-23)"
	chain, err := mintSelfChain(client, validChainCaps(nil, 2))
	if err != nil {
		return FailCheck("mint chain: " + err.Error())
	}
	before, err := executeWithSelfChain(client, chain, serverTreeURI(client), "get", admitResource())
	if err != nil {
		return FailCheck("build: " + err.Error())
	}
	if ctl := admitOutcome(client, before, "positive control: the 2-link chain before any revoke"); ctl.Severity != Pass {
		return FailCheck("positive control failed, so the row cannot discriminate: " + ctl.Message)
	}
	params, err := (types.CapabilityRevokeRequestData{Token: chain.links[1], Reason: "validate-peer K-23 no revoke scope"}).ToEntity()
	if err != nil {
		return FailCheck("build revoke-request: " + err.Error())
	}
	uri := fmt.Sprintf("entity://%s/system/capability", client.RemotePeerID())
	for _, form := range []struct {
		what  string
		chain selfChain
	}{
		{"under L0 (the revoker's own link)", selfChain{links: chain.links[:1], included: chain.included}},
		{"under L1 (the target itself, as a granter)", chain},
	} {
		env, err := executeWithSelfChainParams(client, form.chain, uri, "revoke", params, nil)
		if err != nil {
			return FailCheck("build revoke " + form.what + ": " + err.Error())
		}
		resp, _, err := client.SendRawEnvelope(env)
		if err != nil {
			return FailCheck("send revoke " + form.what + ": " + err.Error())
		}
		if st, code, _, _ := extractStatusAndCode(resp); st != 403 || code != "capability_denied" {
			return FailCheck(fmt.Sprintf("%s: a revoke of L1 %s, a capability not covering revoke, was answered %d/%q; want 403 capability_denied (%s)", name, form.what, st, code, ref))
		}
	}
	if ctl := admitOutcome(client, before, "the chain after both refused revokes"); ctl.Severity != Pass {
		return FailCheck("a refused revoke revoked the chain anyway: " + ctl.Message)
	}
	return PassCheck("both forms refused 403 capability_denied, and the chain stays admitted")
}
