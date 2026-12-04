package validate

import (
	"context"
	"encoding/hex"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Landed §6.2 `request` steps 3–4: the request is subset-validated against the
// caller's capability AND the matched policy entry, and `expires_at` takes
// `created_at + policy_entry.ttl_ms` as a MIN_DEFINED term. Neither half was
// driven: keystone measured five peers that read only the caller's capability
// at 0F (keystone
// ROUTING-2026-10-11-b-entity-core-go-your-check-set-does-not-drive-the-request-policy-ceiling-and-one-row-collides-with-itself §1).
//
// To discriminate, the entry must be NARROWER than the caller's capability.
// A named key's handshake token is floor ∪ entry, so the rows connect the key
// under a broad entry, then rewrite the entry narrower. A policy write does not
// alter a capability already delivered (landed §6.2 CAP-4), so the caller's
// token stays broad while the entry that ceilings `request` is narrow.

func treeGetGrant(resources ...string) types.GrantEntry {
	return types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: resources},
		Operations: types.CapabilityScope{Include: []string{"get"}},
	}
}

func configurePolicy(ctx context.Context, admin *PeerClient, pattern string, grants []types.GrantEntry, ttlMs *uint64, note string) error {
	params, err := types.CapabilityPolicyEntryData{PeerPattern: pattern, Grants: grants, TTLMs: ttlMs, Notes: note}.ToEntity()
	if err != nil {
		return err
	}
	env, _, err := admin.SendExecute(ctx, fmt.Sprintf("entity://%s/system/capability", admin.remotePeerID), "configure", params,
		&types.ResourceTarget{Targets: []string{"system/capability/policy/" + pattern}})
	if err != nil {
		return err
	}
	if st := rdStatus(env); st != 200 {
		return fmt.Errorf("configure of the policy entry answered %d", st)
	}
	return nil
}

// narrowedEntryClient connects a fresh key named by a broad entry (tree:get
// /*/*, no ttl_ms), then rewrites that entry to `grants` with `ttlMs`.
func narrowedEntryClient(ctx context.Context, admin *PeerClient, grants []types.GrantEntry, ttlMs *uint64) (*PeerClient, error) {
	kp, err := crypto.Generate()
	if err != nil {
		return nil, err
	}
	id, err := kp.IdentityEntity()
	if err != nil {
		return nil, err
	}
	pattern := hex.EncodeToString(id.ContentHash.Bytes())
	if err := configurePolicy(ctx, admin, pattern, []types.GrantEntry{treeGetGrant("/*/*")}, nil, "validate-peer §6.2 request ceiling: broad"); err != nil {
		return nil, err
	}
	c, err := connectAsKeypair(ctx, admin.addr, kp)
	if err != nil {
		return nil, err
	}
	if err := configurePolicy(ctx, admin, pattern, grants, ttlMs, "validate-peer §6.2 request ceiling: narrowed"); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// requestOwnCap sends capability:request under c's connection token and
// returns the status, error code, and the minted token on 200.
func requestOwnCap(ctx context.Context, c *PeerClient, grants []types.GrantEntry, ttlMs *uint64) (uint, string, *types.CapabilityTokenData, error) {
	params, err := types.CapabilityRequestData{Grants: grants, TTLMs: ttlMs}.ToEntity()
	if err != nil {
		return 0, "", nil, err
	}
	env, _, err := c.SendExecute(ctx, fmt.Sprintf("entity://%s/system/capability", c.RemotePeerID()), "request", params, nil)
	if err != nil {
		return 0, "", nil, err
	}
	st, code, _, _ := extractStatusAndCode(env)
	if st != 200 {
		return st, code, nil, nil
	}
	rd, err := types.ExecuteResponseDataFromEntity(env.Root)
	if err != nil {
		return st, code, nil, err
	}
	var res entity.Entity
	if err := ecf.Decode(rd.Result, &res); err != nil {
		return st, code, nil, fmt.Errorf("decode result: %w", err)
	}
	var g types.CapabilityGrantData
	if err := ecf.Decode(res.Data, &g); err != nil {
		return st, code, nil, fmt.Errorf("decode grant: %w", err)
	}
	tokEnt, ok := env.Included[g.Token]
	if !ok {
		return st, code, nil, fmt.Errorf("minted token %s not in response included", g.Token)
	}
	td, err := types.CapabilityTokenDataFromEntity(tokEnt)
	if err != nil {
		return st, code, nil, err
	}
	return st, code, &td, nil
}

// probeRequestPolicyScopeCeiling: the caller's token covers tree:get /*/*; its
// entry now covers only system/type/*. Requesting /*/* MUST be 403
// scope_exceeds_authority; requesting system/type/* (the positive control)
// MUST mint.
func probeRequestPolicyScopeCeiling(ctx context.Context, admin *PeerClient) CheckOutcome {
	c, err := narrowedEntryClient(ctx, admin, []types.GrantEntry{treeGetGrant("system/type/*")}, nil)
	if err != nil {
		return FailCheck("could not connect a key and narrow its policy entry, so the row cannot run: " + err.Error())
	}
	defer c.Close()
	st, code, _, err := requestOwnCap(ctx, c, []types.GrantEntry{treeGetGrant("system/type/*")}, nil)
	if err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("positive control: a request inside both the caller's token and its entry answered %d/%q (%v), so the row cannot discriminate", st, code, err))
	}
	st, code, _, err = requestOwnCap(ctx, c, []types.GrantEntry{treeGetGrant("/*/*")}, nil)
	if err != nil {
		return FailCheck("send: " + err.Error())
	}
	if st != 403 || code != "scope_exceeds_authority" {
		return FailCheck(fmt.Sprintf("a request the caller's token covers but its policy entry does not answered %d/%q, want 403 scope_exceeds_authority — the mint read only the caller's capability (§6.2 step 3)", st, code))
	}
	return PassCheck("inside the entry → minted; inside the caller's token but outside the entry → 403 scope_exceeds_authority")
}

// probeRequestPolicyTTLCeiling: the caller's token has no expires_at; its entry
// now sets ttl_ms 60 s; the request asks 10 min. The minted expires_at MUST be
// exactly created_at + 60 s (§6.2 step 4, MIN_DEFINED).
func probeRequestPolicyTTLCeiling(ctx context.Context, admin *PeerClient) CheckOutcome {
	const entryTTL = uint64(60_000)
	c, err := narrowedEntryClient(ctx, admin, []types.GrantEntry{treeGetGrant("/*/*")}, ptrU64(entryTTL))
	if err != nil {
		return FailCheck("could not connect a key and set its entry's ttl_ms, so the row cannot run: " + err.Error())
	}
	defer c.Close()
	if tok, err := types.CapabilityTokenDataFromEntity(c.CapEntity()); err != nil || tok.ExpiresAt != nil {
		return FailCheck(fmt.Sprintf("the caller's handshake token was expected to carry no expires_at (its entry set none at handshake), so the entry's term would not be the only bound: %v", err))
	}
	st, code, minted, err := requestOwnCap(ctx, c, []types.GrantEntry{treeGetGrant("system/type/*")}, ptrU64(600_000))
	if err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("a request inside the entry answered %d/%q (%v); an over-long ttl_ms is clamped, not refused (§6.2 step 4)", st, code, err))
	}
	if minted.ExpiresAt == nil {
		return FailCheck("the minted token has no expires_at; the entry's ttl_ms is a defined term (§6.2 step 4)")
	}
	if got := *minted.ExpiresAt - minted.CreatedAt; got != entryTTL {
		return FailCheck(fmt.Sprintf("minted lifetime %d ms, want exactly the entry's ttl_ms %d (the request asked 600000) — the mint ignored policy_entry.ttl_ms (§6.2 step 4)", got, entryTTL))
	}
	return PassCheck(fmt.Sprintf("request for 600000 ms under an entry with ttl_ms %d minted exactly %d ms", entryTTL, entryTTL))
}
