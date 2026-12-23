package validate

import (
	"context"
	"fmt"
	"strings"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// K-38 — core post-0.8.3.25 rev 14 S-15 rule 3: what a peer minted at a
// caller's request records the caller's token as `parent`, and whatever reads
// it checks that link. Revoking the token ends what it minted. Each row is an
// admit-then-deny on one token: the mint works while the token stands, then
// the token is revoked at the peer.
//
// Not driven here: K-38's expiry arm (register under a token that expires;
// after it, 403 permission_denied). Reaching it on the wire means waiting out
// the peer's skew S (RECOMMENDED 30 s, at most 300 s); go pins it in
// ext/handlers TestRegisterIsBoundedByTheCaller and core/capability's parent
// link tests instead.

func runRev14S15Rows(ctx context.Context, r *CheckRunner, c *PeerClient) {
	r.Declare("s15_register_token_revoked_handler_refused", "V7 §6.2 register/configure and §6.8 handler-grant validation as amended by core post-0.8.3.25 rev 14 S-15 rule 3 (K-38) — register a handler under a one-link token, dispatch it (200, or 501 with no evaluator — §6.1, after the grant check), revoke the token at the peer; the handler's next dispatch is 403 permission_denied (its own grant failed, §6.8; 0.8.3.26, keystone F99)")
	r.Declare("s15_configure_token_revoked_entry_mints_nothing", "V7 §6.2 register/configure and §6.8 handler-grant validation as amended by core post-0.8.3.25 rev 14 S-15 rule 3 (K-38) — configure an entry for a fresh identity under a one-link token; its handshake token carries the entry's grant; revoke the configuring token; its next handshake token carries nothing from the entry")
	r.Declare("c9_dead_entry_keeps_ttl_not_expiry", "V7 §4.4/§6.2 as amended by core post-0.8.3.25 B C-9 (DRAFT 2, ruled 2026-10-13) — an entry with ttl_ms 1 h configured under a token expiring in 3 min: live, its handshake token expires no later than the entry; once the configuring token is revoked the entry is dead, its grant is not minted, and the token lives by ttl_ms, not capped by the entry's expires_at")
	r.Declare("s15_persisted_token_not_carried_denied", "V7 §5.2 as amended by core post-0.8.3.25 rev 14 S-10/S-15 — a token register persisted at the peer, presented by hash without carrying it in included, is 403; carried, the same request is admitted (keystone ROUTING-2026-10-12-b §2)")

	stamp := fmt.Sprintf("%d", time.Now().UnixNano())
	r.Run("s15_register_token_revoked_handler_refused", func() CheckOutcome { return probeK38Register(ctx, c, stamp) })
	r.Run("s15_configure_token_revoked_entry_mints_nothing", func() CheckOutcome { return probeK38Configure(ctx, c, stamp) })
	r.Run("s15_persisted_token_not_carried_denied", func() CheckOutcome { return probePersistedTokenNotCarried(ctx, c, stamp) })
	r.Run("c9_dead_entry_keeps_ttl_not_expiry", func() CheckOutcome { return probeC9DeadEntryLifetime(ctx, c, stamp) })
}

// probeC9DeadEntryLifetime: core post-0.8.3.25 B C-9 (DRAFT 2, ruled
// 2026-10-13). An entry configured under a token expiring in three minutes,
// with ttl_ms of an hour, mints a token capped at the entry's expires_at
// while it lives (S-15). Revoke the configuring token and the entry is dead:
// its grants contribute nothing, its ttl_ms still sets the lifetime, and its
// expires_at no longer caps it. The pre-C-9 reading (go until 2026-10-13)
// capped the dead entry's floor at three minutes — or at zero once past —
// which this row tells apart from an hour.
func probeC9DeadEntryLifetime(ctx context.Context, c *PeerClient, stamp string) CheckOutcome {
	marker := "app/c9-" + stamp
	entryGrant := treeGetGrant("/*/" + marker + "/*")
	now := uint64(time.Now().UnixMilli())
	short := now + 3*60_000
	hour := uint64(60 * 60_000)
	chain, err := mintSelfChain(c, []chainCap{{
		grant:     types.GrantEntry{Handlers: types.CapabilityScope{Include: []string{"system/capability"}}, Resources: types.CapabilityScope{Include: []string{"/*/system/capability/policy/*"}}, Operations: types.CapabilityScope{Include: []string{"configure"}}},
		extra:     []types.GrantEntry{entryGrant},
		expiresAt: &short,
	}})
	if err != nil {
		return FailCheck("mint the configuring token: " + err.Error())
	}
	kp, err := crypto.Generate()
	if err != nil {
		return FailCheck(err.Error())
	}
	id, err := kp.IdentityEntity()
	if err != nil {
		return FailCheck(err.Error())
	}
	pattern := hexPattern(id.ContentHash)
	params, err := types.CapabilityPolicyEntryData{PeerPattern: pattern, Grants: []types.GrantEntry{entryGrant}, TTLMs: &hour, Notes: "validate-peer C-9"}.ToEntity()
	if err != nil {
		return FailCheck(err.Error())
	}
	if st, code, _, err := s15Send(c, chain, "system/capability", "configure", params, "system/capability/policy/"+pattern); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("configure under the token answered %d/%q (%v), want 200", st, code, err))
	}
	lifetime := func() (*uint64, bool, error) {
		cl, err := connectAsKeypair(ctx, c.addr, kp)
		if err != nil {
			return nil, false, err
		}
		defer cl.Close()
		td, err := types.CapabilityTokenDataFromEntity(cl.CapEntity())
		if err != nil {
			return nil, false, err
		}
		has, err := grantsName(cl, marker)
		return td.ExpiresAt, has, err
	}
	exp, has, err := lifetime()
	if err != nil {
		return FailCheck("connect the configured identity: " + err.Error())
	}
	if !has || exp == nil || *exp > short {
		got := "absent"
		if exp != nil {
			got = fmt.Sprintf("%d (%+d ms past the entry)", *exp, int64(*exp)-int64(short))
		}
		return FailCheck(fmt.Sprintf("positive control: while the entry lives, its token should carry the entry's grant and expire no later than the entry (S-15); grant=%v expires_at=%s, entry expires_at %d", has, got, short))
	}
	if ok, why := revokeAtPeer(c, chain.links[0], chain.included); !ok {
		return SkipCheck(why)
	}
	exp, has, err = lifetime()
	if err != nil {
		return FailCheck("reconnect the configured identity: " + err.Error())
	}
	if has {
		return FailCheck("the dead entry's grant is still minted (§6.2: a dead entry grants nothing)")
	}
	after := uint64(time.Now().UnixMilli())
	if exp == nil {
		return FailCheck("the dead entry's token has no expires_at: its ttl_ms must still set the lifetime (B C-9: a dead entry keeps its restrictions)")
	}
	if *exp <= short+60_000 || *exp > after+hour+60_000 {
		return FailCheck(fmt.Sprintf("the dead entry's token expires at %d (now %d): want about now + ttl_ms (%d ms), not capped by the entry's expires_at %d (B C-9)", *exp, after, hour, short))
	}
	return PassCheck(fmt.Sprintf("live: capped at the entry's expires_at; dead: no grant, and the token lives %d s by ttl_ms", (*exp-after)/1000))
}

// k38RegisterChain is a one-link token covering register on system/handler/*
// and tree:get on system/type/* — enough to register a handler that reads a
// type definition under its own grant.
func k38RegisterChain(c *PeerClient) (selfChain, error) {
	return mintSelfChain(c, []chainCap{{
		grant: types.GrantEntry{Handlers: types.CapabilityScope{Include: []string{"system/handler"}}, Resources: types.CapabilityScope{Include: []string{"/*/system/handler/*"}}, Operations: types.CapabilityScope{Include: []string{"register", "unregister"}}},
		extra: []types.GrantEntry{treeGetGrant("/*/system/type/*")},
	}})
}

func dispatchStatus(ctx context.Context, c *PeerClient, pattern, op string) (uint, string, error) {
	params, err := buildAnyParams(map[string]interface{}{})
	if err != nil {
		return 0, "", err
	}
	env, _, err := c.SendExecute(ctx, fmt.Sprintf("entity://%s/%s", c.RemotePeerID(), pattern), op, params, nil)
	if err != nil {
		return 0, "", err
	}
	st, code, _, err := extractStatusAndCode(env)
	return st, code, err
}

func probeK38Register(ctx context.Context, c *PeerClient, stamp string) CheckOutcome {
	peerID := string(c.RemotePeerID())
	chain, err := k38RegisterChain(c)
	if err != nil {
		return FailCheck("mint the registering token: " + err.Error())
	}
	slot := "app/k38-reg-" + stamp
	lookup, _ := types.ComputeLookupTreeData{Path: fmt.Sprintf("/%s/system/type/%s", peerID, types.TypePeer)}.ToEntity()
	if _, err := c.TreePut(ctx, slot+"/expr", lookup); err != nil {
		return FailCheck("put expression: " + err.Error())
	}
	st, code, _, err := s15Register(c, chain, slot, []types.GrantEntry{treeGetGrant("/*/system/type/*")})
	if err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("register under the token answered %d/%q (%v), want 200", st, code, err))
	}
	defer func() { _ = unregisterHandler(ctx, c, peerID, slot) }()
	// Positive control: the handler's own grant passes §6.8. A peer with an
	// evaluator runs the body (200); a core peer has no runnable body and
	// answers 501 unsupported_operation, which §6.1 *No runnable body* and
	// §6.5 place AFTER the handler-grant validation — so 501 also proves the
	// grant passed (a failing grant is 403 permission_denied, never 501).
	before, bcode, err := dispatchStatus(ctx, c, slot, "compute")
	if err != nil || !(before == 200 || (before == 501 && bcode == "unsupported_operation")) {
		return FailCheck(fmt.Sprintf("positive control: the handler answered %d/%q (%v) before its token was revoked, want 200, or 501 unsupported_operation from a peer with no evaluator (§6.1)", before, bcode, err))
	}
	if ok, why := revokeAtPeer(c, chain.links[0], chain.included); !ok {
		return SkipCheck(why)
	}
	st, code, err = dispatchStatus(ctx, c, slot, "compute")
	if err != nil {
		return FailCheck("dispatch after revoke: " + err.Error())
	}
	if st != 403 || code != "permission_denied" {
		return FailCheck(fmt.Sprintf("after the registering token was revoked the handler answered %d/%q, want 403 permission_denied (§6.8: the handler's own grant failed) — the handler outlives the token that authorized it", st, code))
	}
	return PassCheck(fmt.Sprintf("%d under the token; after revoking it, 403 permission_denied", before))
}

// grantsName reports whether any grant entry's resources name marker.
func grantsName(c *PeerClient, marker string) (bool, error) {
	td, err := types.CapabilityTokenDataFromEntity(c.CapEntity())
	if err != nil {
		return false, err
	}
	for _, g := range td.Grants {
		for _, res := range g.Resources.Include {
			if strings.Contains(res, marker) {
				return true, nil
			}
		}
	}
	return false, nil
}

func probeK38Configure(ctx context.Context, c *PeerClient, stamp string) CheckOutcome {
	marker := "app/k38-cfg-" + stamp
	entryGrant := treeGetGrant("/*/" + marker + "/*")
	chain, err := mintSelfChain(c, []chainCap{{
		grant: types.GrantEntry{Handlers: types.CapabilityScope{Include: []string{"system/capability"}}, Resources: types.CapabilityScope{Include: []string{"/*/system/capability/policy/*"}}, Operations: types.CapabilityScope{Include: []string{"configure"}}},
		extra: []types.GrantEntry{entryGrant},
	}})
	if err != nil {
		return FailCheck("mint the configuring token: " + err.Error())
	}
	kp, err := crypto.Generate()
	if err != nil {
		return FailCheck(err.Error())
	}
	id, err := kp.IdentityEntity()
	if err != nil {
		return FailCheck(err.Error())
	}
	pattern := hexPattern(id.ContentHash)
	params, err := types.CapabilityPolicyEntryData{PeerPattern: pattern, Grants: []types.GrantEntry{entryGrant}, Notes: "validate-peer K-38"}.ToEntity()
	if err != nil {
		return FailCheck(err.Error())
	}
	if st, code, _, err := s15Send(c, chain, "system/capability", "configure", params, "system/capability/policy/"+pattern); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("configure under the token answered %d/%q (%v), want 200", st, code, err))
	}
	before, err := connectAsKeypair(ctx, c.addr, kp)
	if err != nil {
		return FailCheck("connect the configured identity: " + err.Error())
	}
	has, err := grantsName(before, marker)
	_ = before.Close()
	if err != nil || !has {
		return FailCheck(fmt.Sprintf("positive control: while the configuring token stands, the identity's handshake token does not carry the entry's grant (%v), so the row cannot discriminate", err))
	}
	if ok, why := revokeAtPeer(c, chain.links[0], chain.included); !ok {
		return SkipCheck(why)
	}
	after, err := connectAsKeypair(ctx, c.addr, kp)
	if err != nil {
		return FailCheck("reconnect the configured identity: " + err.Error())
	}
	has, err = grantsName(after, marker)
	_ = after.Close()
	if err != nil {
		return FailCheck("decode the handshake token: " + err.Error())
	}
	if has {
		return FailCheck("after the configuring token was revoked, the identity's handshake token still carries the entry's grant — the entry outlives the token that wrote it")
	}
	return PassCheck("the entry's grant is minted while its configuring token stands, and not after it is revoked")
}

func probePersistedTokenNotCarried(ctx context.Context, c *PeerClient, stamp string) CheckOutcome {
	peerID := string(c.RemotePeerID())
	chain, err := k38RegisterChain(c)
	if err != nil {
		return FailCheck("mint the token: " + err.Error())
	}
	slot := "app/k38-persist-" + stamp
	if st, code, _, err := s15Register(c, chain, slot, nil); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("register under the token answered %d/%q (%v), want 200 — the token is persisted by it", st, code, err))
	}
	defer func() { _ = unregisterHandler(ctx, c, peerID, slot) }()
	res := &types.ResourceTarget{Targets: []string{"system/type/" + types.TypePeer}}
	carried, err := executeWithSelfChain(c, chain, serverTreeURI(c), "get", res)
	if err != nil {
		return FailCheck("build: " + err.Error())
	}
	if ctl := admitOutcome(c, carried, "the persisted token, carried"); ctl.Severity != Pass {
		return FailCheck("positive control failed, so the row cannot discriminate: " + ctl.Message)
	}
	bare, err := executeWithSelfChain(c, chain, serverTreeURI(c), "get", res)
	if err != nil {
		return FailCheck("build: " + err.Error())
	}
	delete(bare.Included, chain.links[len(chain.links)-1])
	resp, _, err := c.SendRawEnvelope(bare)
	if err != nil {
		return FailCheck("send: " + err.Error())
	}
	if st, code, _, _ := extractStatusAndCode(resp); st != 403 {
		return FailCheck(fmt.Sprintf("the persisted token presented by hash and not carried answered %d/%q, want 403 — the presented capability is read from the store", st, code))
	}
	return PassCheck("carried: admitted; by hash only, after register persisted it: 403")
}

func hexPattern(h hash.Hash) string { return fmt.Sprintf("%x", h.Bytes()) }
