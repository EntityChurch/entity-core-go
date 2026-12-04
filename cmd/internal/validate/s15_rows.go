package validate

import (
	"context"
	"encoding/hex"
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// K-37 — core post-0.8.3.25 rev 14 S-15: a peer mints at a caller's request
// no more than the caller's presented capability covers, no longer, and under
// it. register: the handler's grant ⊆ the registrant's capability, exactly
// that grant when within, expiring with the presented token and recording it
// as parent, an empty grant when none is declared. configure: the entry's
// grants ⊆ the caller's capability. Beyond the caller: 403
// scope_exceeds_authority. K-38's rows are in rev14_rows.go.

// s15Chain is a one-link self-delegated chain from the harness's own token,
// narrowed to register/unregister on system/handler/*, configure on the
// policy subtree, and tree:get on system/type/* — so tree:get /*/* is beyond
// it under any posture, open access included. S-15 bounds by the PRESENTED
// capability, which is this link. Its patterns are absolute: a link's
// relative pattern resolves in its granter's namespace, the harness's.
func s15Chain(c *PeerClient) (selfChain, error) {
	return mintSelfChain(c, []chainCap{{
		grant: types.GrantEntry{Handlers: types.CapabilityScope{Include: []string{"system/handler"}}, Resources: types.CapabilityScope{Include: []string{"/*/system/handler/*"}}, Operations: types.CapabilityScope{Include: []string{"register", "unregister"}}},
		extra: []types.GrantEntry{
			{Handlers: types.CapabilityScope{Include: []string{"system/capability"}}, Resources: types.CapabilityScope{Include: []string{"/*/system/capability/policy/*"}}, Operations: types.CapabilityScope{Include: []string{"configure"}}},
			treeGetGrant("/*/system/type/*"),
		},
	}})
}

func s15Send(c *PeerClient, chain selfChain, handlerPath, op string, params entity.Entity, target string) (uint, string, *types.ExecuteResponseData, error) {
	env, err := executeWithSelfChainParams(c, chain, fmt.Sprintf("entity://%s/%s", c.RemotePeerID(), handlerPath), op, params,
		&types.ResourceTarget{Targets: []string{target}})
	if err != nil {
		return 0, "", nil, err
	}
	resp, _, err := c.SendRawEnvelope(env)
	if err != nil {
		return 0, "", nil, err
	}
	st, code, _, _ := extractStatusAndCode(resp)
	rd, err := types.ExecuteResponseDataFromEntity(resp.Root)
	if err != nil {
		return st, code, nil, err
	}
	return st, code, &rd, nil
}

func s15Register(c *PeerClient, chain selfChain, pattern string, scope []types.GrantEntry) (uint, string, *types.RegisterResultData, error) {
	reqEnt, err := types.RegisterRequestData{RequestedScope: scope, Manifest: types.HandlerManifestData{
		Pattern: pattern, Name: pattern,
		Operations:     map[string]types.HandlerOperationSpec{"compute": {InputType: "primitive/any", OutputType: "primitive/any"}},
		ExpressionPath: pattern + "/expr",
	}}.ToEntity()
	if err != nil {
		return 0, "", nil, err
	}
	st, code, rd, err := s15Send(c, chain, "system/handler", "register", reqEnt, "system/handler/"+pattern)
	if err != nil || st != 200 {
		return st, code, nil, err
	}
	var res entity.Entity
	if err := ecf.Decode(rd.Result, &res); err != nil {
		return st, code, nil, err
	}
	var out types.RegisterResultData
	if err := ecf.Decode(res.Data, &out); err != nil {
		return st, code, nil, fmt.Errorf("decode register-result: %w", err)
	}
	return st, code, &out, nil
}

func runS15Rows(ctx context.Context, client *PeerClient) []CheckResult {
	r := NewCheckRunner(catSecurity)
	r.Declare("s15_register_beyond_caller_refused", "V7 §6.2 register as amended by core post-0.8.3.25 rev 14 S-15 (K-37) — register with a requested_scope the caller does not hold is 403 scope_exceeds_authority, and nothing is bound at the pattern")
	r.Declare("s15_register_within_caller_is_that_grant", "V7 §6.2 register as amended by core post-0.8.3.25 rev 14 S-15 (K-37) — register with a scope the caller holds is 200, and the handler's grant is exactly that scope")
	r.Declare("s15_register_no_scope_empty_grant", "V7 §6.2 register as amended by core post-0.8.3.25 rev 14 S-15 (K-37) — a caller's handler declaring no scope gets an empty grant")
	r.Declare("s15_configure_beyond_caller_refused", "V7 §6.2 configure as amended by core post-0.8.3.25 rev 14 S-15 (K-37) — configure of a policy entry granting what the caller does not hold is 403 scope_exceeds_authority")

	c := client
	chain, err := s15Chain(c)
	if err != nil {
		msg := "could not mint the narrowed link, so the K-37 rows cannot run: " + err.Error()
		for _, n := range []string{"s15_register_beyond_caller_refused", "s15_register_within_caller_is_that_grant", "s15_register_no_scope_empty_grant", "s15_configure_beyond_caller_refused"} {
			r.Run(n, func() CheckOutcome { return FailCheck(msg) })
		}
		return r.Results()
	}
	stamp := fmt.Sprintf("%d", time.Now().UnixNano())
	peerID := string(c.RemotePeerID())

	r.Run("s15_register_beyond_caller_refused", func() CheckOutcome {
		pattern := "app/k37-wide-" + stamp
		st, code, _, err := s15Register(c, chain, pattern, []types.GrantEntry{treeGetGrant("/*/*")})
		if err != nil {
			return FailCheck("send: " + err.Error())
		}
		if st != 403 || code != "scope_exceeds_authority" {
			_ = unregisterHandler(ctx, c, peerID, pattern)
			return FailCheck(fmt.Sprintf("register beyond the caller answered %d/%q, want 403 scope_exceeds_authority", st, code))
		}
		if _, _, err := client.TreeGet(ctx, "system/handler/"+pattern); err == nil {
			return FailCheck("the refused register bound a manifest at system/handler/" + pattern)
		}
		return PassCheck("403 scope_exceeds_authority, and nothing bound")
	})
	r.Run("s15_register_within_caller_is_that_grant", func() CheckOutcome {
		pattern := "app/k37-within-" + stamp
		st, code, res, err := s15Register(c, chain, pattern, []types.GrantEntry{treeGetGrant("system/type/*")})
		if err != nil || st != 200 || res == nil {
			return FailCheck(fmt.Sprintf("register within the caller answered %d/%q (%v), want 200 — the positive control", st, code, err))
		}
		defer func() { _ = unregisterHandler(ctx, c, peerID, pattern) }()
		g := res.Grant.Grants
		if len(g) != 1 || len(g[0].Resources.Include) != 1 || g[0].Resources.Include[0] != "system/type/*" || g[0].Handlers.Include[0] != "system/tree" {
			return FailCheck(fmt.Sprintf("the handler's grant is %+v, want exactly tree:get system/type/*", g))
		}
		leaf := chain.links[len(chain.links)-1]
		leafData, err := types.CapabilityTokenDataFromEntity(chain.included[leaf])
		if err != nil {
			return FailCheck("decode the presented link: " + err.Error())
		}
		if res.Grant.ExpiresAt == nil || leafData.ExpiresAt == nil || *res.Grant.ExpiresAt != *leafData.ExpiresAt {
			return FailCheck(fmt.Sprintf("the handler's grant expires_at is %v, want the presented token's %v (rule 2)", res.Grant.ExpiresAt, leafData.ExpiresAt))
		}
		// Rule 3's link is minted_under (B C-10, ruled); parent is §5.5's
		// chain link only and a minted grant carries none.
		if res.Grant.MintedUnder == nil || *res.Grant.MintedUnder != leaf {
			return FailCheck(fmt.Sprintf("the handler's grant minted_under is %v, want the presented token %s (rule 3, B C-10)", res.Grant.MintedUnder, leaf))
		}
		if res.Grant.Parent != nil {
			return FailCheck(fmt.Sprintf("the handler's grant carries parent %s: S-15's link is minted_under, and parent is §5.5's chain link only (B C-10)", *res.Grant.Parent))
		}
		return PassCheck("200, and the grant is exactly the requested scope, expiring with the presented token and naming it as minted_under")
	})
	r.Run("s15_register_no_scope_empty_grant", func() CheckOutcome {
		pattern := "app/k37-none-" + stamp
		st, code, res, err := s15Register(c, chain, pattern, nil)
		if err != nil || st != 200 || res == nil {
			return FailCheck(fmt.Sprintf("register with no scope answered %d/%q (%v), want 200", st, code, err))
		}
		defer func() { _ = unregisterHandler(ctx, c, peerID, pattern) }()
		if len(res.Grant.Grants) != 0 {
			return FailCheck(fmt.Sprintf("a caller's handler declaring no scope got %d grant entries; want an empty grant, not the default self-grant", len(res.Grant.Grants)))
		}
		return PassCheck("200, and the grant is empty")
	})
	r.Run("s15_configure_beyond_caller_refused", func() CheckOutcome {
		kp, _ := crypto.Generate()
		id, _ := kp.IdentityEntity()
		pattern := hex.EncodeToString(id.ContentHash.Bytes())
		params, err := types.CapabilityPolicyEntryData{PeerPattern: pattern, Grants: []types.GrantEntry{treeGetGrant("/*/*")}}.ToEntity()
		if err != nil {
			return FailCheck(err.Error())
		}
		st, code, _, err := s15Send(c, chain, "system/capability", "configure", params, "system/capability/policy/"+pattern)
		if err != nil {
			return FailCheck("send: " + err.Error())
		}
		if st != 403 || code != "scope_exceeds_authority" {
			return FailCheck(fmt.Sprintf("configure beyond the caller answered %d/%q, want 403 scope_exceeds_authority", st, code))
		}
		within, _ := types.CapabilityPolicyEntryData{PeerPattern: pattern, Grants: []types.GrantEntry{treeGetGrant("system/type/*")}}.ToEntity()
		st, code, _, err = s15Send(c, chain, "system/capability", "configure", within, "system/capability/policy/"+pattern)
		if err != nil {
			return FailCheck("send positive control: " + err.Error())
		}
		if st != 200 {
			return FailCheck(fmt.Sprintf("positive control: configure within the caller answered %d/%q, so the refusal cannot be attributed to S-15", st, code))
		}
		return PassCheck("beyond → 403 scope_exceeds_authority; within → 200")
	})
	runRev14S15Rows(ctx, r, c)
	return r.Results()
}
