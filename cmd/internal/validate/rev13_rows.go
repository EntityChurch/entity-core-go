package validate

import (
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/types"
)

// Core post-0.8.3.25 rev 13 rows: revoke's resource (K-23) and S-8's two
// delegation arms (K-24). Each is a deny paired with an admit twin built the
// same way, so a peer that refuses every chain fails it.

// probeRevokeResourceBound: a 2-link tree chain T is admitted; a revoke of
// T's leaf under a link granting system/capability:revoke over
// /{peer}/app/only/* is 403 capability_denied and T stays admitted; under a
// link over /{peer}/system/capability/revocations/* it is 200 and T is then
// 403 capability_revoked. Absolute patterns: a self-delegated link's granter
// is the client, whose frame a relative pattern would name (§5.5a).
func probeRevokeResourceBound(client *PeerClient) CheckOutcome {
	target, err := mintSelfChain(client, validChainCaps(nil, 2))
	if err != nil {
		return FailCheck("mint target chain: " + err.Error())
	}
	use, err := executeWithSelfChain(client, target, serverTreeURI(client), "get", admitResource())
	if err != nil {
		return FailCheck("build: " + err.Error())
	}
	if ctl := admitOutcome(client, use, "positive control: the target chain before any revoke"); ctl.Severity != Pass {
		return FailCheck("positive control failed, so the row cannot discriminate: " + ctl.Message)
	}
	peer := string(client.RemotePeerID())
	revokeUnderResource := func(resource string) (uint, string, error) {
		chain, err := mintSelfChain(client, []chainCap{{grant: types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"system/capability"}},
			Resources:  types.CapabilityScope{Include: []string{"/" + peer + "/" + resource}},
			Operations: types.CapabilityScope{Include: []string{"revoke"}},
		}}})
		if err != nil {
			return 0, "", err
		}
		params, err := types.CapabilityRevokeRequestData{Token: target.links[1], Reason: "validate-peer K-23 revoke resource"}.ToEntity()
		if err != nil {
			return 0, "", err
		}
		env, err := executeWithSelfChainParams(client, chain, fmt.Sprintf("entity://%s/system/capability", peer), "revoke", params, nil)
		if err != nil {
			return 0, "", err
		}
		resp, _, err := client.SendRawEnvelope(env)
		if err != nil {
			return 0, "", err
		}
		st, code, _, _ := extractStatusAndCode(resp)
		return uint(st), code, nil
	}
	if st, code, err := revokeUnderResource("app/only/*"); err != nil || st != 403 || code != "capability_denied" {
		return FailCheck(fmt.Sprintf("a revoke grant over app/only/* answered %d/%q (%v); want 403 capability_denied — its resources do not cover the marker it writes", st, code, err))
	}
	if ctl := admitOutcome(client, use, "the target after the refused revoke"); ctl.Severity != Pass {
		return FailCheck("a refused revoke revoked the target anyway: " + ctl.Message)
	}
	if st, code, err := revokeUnderResource("system/capability/revocations/*"); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("a revoke grant over system/capability/revocations/* answered %d/%q (%v); want 200 — the arm that shows a resource-scoped revoke grant can revoke", st, code, err))
	}
	after, err := executeWithSelfChain(client, target, serverTreeURI(client), "get", admitResource())
	if err != nil {
		return FailCheck("build: " + err.Error())
	}
	resp, _, err := client.SendRawEnvelope(after)
	if err != nil {
		return FailCheck("send: " + err.Error())
	}
	if st, code, _, _ := extractStatusAndCode(resp); st != 403 || code != "capability_revoked" {
		return FailCheck(fmt.Sprintf("after the permitted revoke the target answered %d/%q, want 403 capability_revoked", st, code))
	}
	return PassCheck("app/only/* → 403 capability_denied, target admitted; system/capability/revocations/* → revoked")
}

// probeLinkExpiringAfterParent: L0 expires in 10 min; L1 expiring in 20 min
// is refused, L1 expiring in 5 min is admitted.
func probeLinkExpiringAfterParent(client *PeerClient) CheckOutcome {
	now := uint64(time.Now().UnixMilli())
	parentExp, late, early := now+10*60_000, now+20*60_000, now+5*60_000
	return denyThenAdmit(client,
		[]chainCap{{grant: validChainCaps(nil, 1)[0].grant, expiresAt: &parentExp}, {grant: validChainCaps(nil, 1)[0].grant, expiresAt: &late}},
		[]chainCap{{grant: validChainCaps(nil, 1)[0].grant, expiresAt: &parentExp}, {grant: validChainCaps(nil, 1)[0].grant, expiresAt: &early}},
		"a link expiring after its parent", "the same link inside its parent's lifetime")
}

// probeMaxDelegationTTLNoExpires: under L0's max_delegation_ttl a leaf with
// no expires_at is refused; under the same caveat a leaf expiring within it is
// admitted.
func probeMaxDelegationTTLNoExpires(client *PeerClient) CheckOutcome {
	ttl := uint64(3_600_000)
	g := validChainCaps(nil, 1)[0].grant
	cav := &types.DelegationCaveats{MaxDelegationTTL: &ttl}
	return denyThenAdmit(client,
		[]chainCap{{grant: g, caveats: cav}, {grant: g, noExpiry: true}},
		[]chainCap{{grant: g, caveats: cav}, {grant: g}},
		"a link with no expires_at under max_delegation_ttl", "the same link expiring within the caveat")
}

// probeNoExpiryUnderExpiringParent (rev 14 S-8, landed §5.6's nil-vs-finite
// rule): under an L0 that expires, a leaf with no expires_at is refused; the
// same leaf expiring exactly when L0 does is admitted.
func probeNoExpiryUnderExpiringParent(client *PeerClient) CheckOutcome {
	exp := uint64(time.Now().UnixMilli()) + 10*60_000
	g := validChainCaps(nil, 1)[0].grant
	return denyThenAdmit(client,
		[]chainCap{{grant: g, expiresAt: &exp}, {grant: g, noExpiry: true}},
		[]chainCap{{grant: g, expiresAt: &exp}, {grant: g, expiresAt: &exp}},
		"a link with no expires_at under a parent that has one", "the same link expiring with its parent")
}

// denyThenAdmit presents deny (must be refused 4xx) then admit (must be
// admitted), each as a fresh chain on a tree:get.
func denyThenAdmit(client *PeerClient, deny, admit []chainCap, denyWhat, admitWhat string) CheckOutcome {
	env, _, err := buildSelfChainExecute(client, admit, serverTreeURI(client), "get", admitResource())
	if err != nil {
		return FailCheck("build: " + err.Error())
	}
	if ctl := admitOutcome(client, env, admitWhat); ctl.Severity != Pass {
		return FailCheck("positive control failed, so the row cannot discriminate: " + ctl.Message)
	}
	env, _, err = buildSelfChainExecute(client, deny, serverTreeURI(client), "get", admitResource())
	if err != nil {
		return FailCheck("build: " + err.Error())
	}
	resp, _, err := client.SendRawEnvelope(env)
	if err != nil {
		return FailCheck("send: " + err.Error())
	}
	st, code, _, _ := extractStatusAndCode(resp)
	if st != 403 {
		return FailCheck(fmt.Sprintf("%s answered %d/%q, want 403", denyWhat, st, code))
	}
	return PassCheck(fmt.Sprintf("%s: 403/%q; %s: admitted", denyWhat, code, admitWhat))
}
