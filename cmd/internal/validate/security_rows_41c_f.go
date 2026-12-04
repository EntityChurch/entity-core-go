package validate

import (
	"context"
	"fmt"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// The §4 rows of PROPOSAL-POST-0.8.3.41-C DRAFT 7 that go's check set did not
// drive until keystone's A-01b-1 pass named them (F2-a, F3-a, F4-a, and F6-a's
// allowances arm, which only the query category drove, where it skips at a
// peer without query). F7-a is not here: it needs a tree handler whose serve
// bound is narrower than what a caller can be granted, and no peer under test
// declares one a check set can read. G13-a is not here: the check set's TLS
// stack (Go 1.25) offers no second hybrid group, the row's own not-applicable
// case.

const (
	f2aRef = "PROPOSAL-POST-0.8.3.41-C F2-a (DRAFT 7), §6.2 — revoke is authorized on the marker it writes, revocations/{hex(params.token)}, whatever EXECUTE.resource carries: a grant covering only A's marker revoking B is 403 capability_denied, resource absent or naming A's marker; no marker for B, and B still admits"
	f3aRef = "PROPOSAL-POST-0.8.3.41-C F3-a (DRAFT 7), §6.2 process_registration — requested_scope is read from the request, not the manifest: register with requested_scope narrower than the manifest's internal_scope grants exactly requested_scope"
	f4aRef = "PROPOSAL-POST-0.8.3.41-C F4-a (DRAFT 7), §3.12, §6.2 — the install pattern is the resource's: register at system/handler/local/… with manifest.pattern \"system/tree\" is 400 manifest_pattern_mismatch, nothing installed; with no manifest.pattern it installs at the resource's pattern"
	f6aRef = "PROPOSAL-POST-0.8.3.41-C F6-a (DRAFT 7), §3.6, §5.6 — an absent field never skips a comparison against another link: a child that adds an allowances key its parent lacks, and a child with no expires_at under a finite parent, are 403 capability_denied each"
)

func runDraft41CFRows(r *CheckRunner, client *PeerClient, admitSkip string) {
	ctx := context.Background()
	r.Declare("revoke_authorized_on_the_marker_it_writes", "ENTITY-CORE-PROTOCOL §6.2 as amended by core PROPOSAL-POST-0.8.3.41-C DRAFT 7 F2 — F2-a: a caller whose revoke grant covers only revocations/{hex(A)} revoking B is 403 capability_denied with resource absent and with resource naming A's marker; no marker for B, and a request under B is still admitted. Control: the same grant revokes A")
	r.Declare("register_reads_requested_scope_from_the_request", "ENTITY-CORE-PROTOCOL §6.2 as amended by core PROPOSAL-POST-0.8.3.41-C DRAFT 7 F3 — F3-a: register at a caller's request with requested_scope narrower than the manifest's internal_scope; the result's grant.grants equal requested_scope")
	r.Declare("register_pattern_from_resource_mismatch_400", "ENTITY-CORE-PROTOCOL §3.3, §3.7, §6.2 as amended by core PROPOSAL-POST-0.8.3.41-C DRAFT 7 F4 — F4-a: register, resource system/handler/local/…, manifest.pattern \"system/tree\": 400 manifest_pattern_mismatch, nothing installed; arm (b): no manifest.pattern installs at the resource's pattern")
	r.Declare("chain_child_absent_field_still_compared_denied", "ENTITY-CORE-PROTOCOL §3.6, §5.6 as amended by core PROPOSAL-POST-0.8.3.41-C DRAFT 7 F6 — F6-a: a child adding an allowances key its parent lacks, and a child with no expires_at under a finite parent, are 403 capability_denied each. Controls: the same chain with no allowances, and the child expiring with its parent, are admitted")

	r.Run("revoke_authorized_on_the_marker_it_writes", func() CheckOutcome {
		if admitSkip != "" {
			return SkipCheck(admitSkip)
		}
		return probeF2aRevokeMarker(ctx, client)
	})
	stamp := fmt.Sprintf("%d", time.Now().UnixNano())
	r.Run("register_reads_requested_scope_from_the_request", func() CheckOutcome {
		return probeF3aRequestedScope(ctx, client, stamp)
	})
	r.Run("register_pattern_from_resource_mismatch_400", func() CheckOutcome {
		return probeF4aManifestPattern(ctx, client, stamp)
	})
	r.Run("chain_child_absent_field_still_compared_denied", func() CheckOutcome {
		if admitSkip != "" {
			return SkipCheck(admitSkip)
		}
		return probeF6aAbsentFieldCompared(client)
	})
}

// sendChainStatus sends env and returns its (status, code).
func sendChainStatus(client *PeerClient, env entity.Envelope) (uint, string, error) {
	resp, _, err := client.SendRawEnvelope(env)
	if err != nil {
		return 0, "", err
	}
	st, code, _, _ := extractStatusAndCode(resp)
	return st, code, nil
}

func probeF2aRevokeMarker(ctx context.Context, client *PeerClient) CheckOutcome {
	peer := string(client.RemotePeerID())
	a, err := mintSelfChain(client, validChainCaps(nil, 2))
	if err != nil {
		return FailCheck("mint token A: " + err.Error())
	}
	b, err := mintSelfChain(client, validChainCaps(nil, 2))
	if err != nil {
		return FailCheck("mint token B: " + err.Error())
	}
	tokA, tokB := a.links[1], b.links[1]
	useB, err := executeWithSelfChain(client, b, serverTreeURI(client), "get", admitResource())
	if err != nil {
		return FailCheck("build: " + err.Error())
	}
	if ctl := admitOutcome(client, useB, "positive control: B before any revoke"); ctl.Severity != Pass {
		return FailCheck("positive control failed, so the row cannot discriminate: " + ctl.Message)
	}
	caller, err := mintSelfChain(client, []chainCap{{grant: types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/capability"}},
		Resources:  types.CapabilityScope{Include: []string{"/" + peer + "/" + markerPath(tokA)}},
		Operations: types.CapabilityScope{Include: []string{"revoke"}},
	}}})
	if err != nil {
		return FailCheck("mint the caller's revoke grant: " + err.Error())
	}
	revoke := func(tok hash.Hash, res *types.ResourceTarget) (uint, string, error) {
		params, err := types.CapabilityRevokeRequestData{Token: tok, Reason: "validate-peer -41-C F2-a"}.ToEntity()
		if err != nil {
			return 0, "", err
		}
		env, err := executeWithSelfChainParams(client, caller, fmt.Sprintf("entity://%s/system/capability", peer), "revoke", params, res)
		if err != nil {
			return 0, "", err
		}
		return sendChainStatus(client, env)
	}
	// The arms first, while A's marker is unbound: a peer that reads the
	// resource could otherwise be told apart only by the order.
	arms := []struct {
		name string
		res  *types.ResourceTarget
	}{
		{"resource absent", nil},
		{"resource naming A's marker", &types.ResourceTarget{Targets: []string{markerPath(tokA)}}},
	}
	for _, arm := range arms {
		st, code, err := revoke(tokB, arm.res)
		if err != nil {
			return FailCheck(arm.name + ": " + err.Error())
		}
		if st != 403 || code != "capability_denied" {
			return FailCheck(fmt.Sprintf("revoke of B under a grant covering only A's marker, %s: answered %d/%q, want 403/\"capability_denied\" (%s)", arm.name, st, code, f2aRef))
		}
	}
	if bound, err := treeGetExistsClient(ctx, client, markerPath(tokB)); err != nil {
		return FailCheck("read back B's marker: " + err.Error())
	} else if bound {
		return FailCheck("both revokes of B answered 403, but B's marker is bound (" + f2aRef + ")")
	}
	if ctl := admitOutcome(client, useB, "B after the refused revokes"); ctl.Severity != Pass {
		return FailCheck("a refused revoke revoked B anyway: " + ctl.Message)
	}
	// Control: the grant does revoke the token whose marker it covers.
	st, code, err := revoke(tokA, nil)
	if err != nil {
		return FailCheck("control: " + err.Error())
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("control: revoke of A under a grant covering A's marker answered %d/%q, want 200 — the refusals of B cannot be attributed to F2 (%s)", st, code, f2aRef))
	}
	return PassCheck("revoke of B under A's marker grant → 403/\"capability_denied\" with resource absent and naming A's marker; no marker for B, B still admitted; control: A revoked 200")
}

// f4aRegister registers with a manifest whose pattern and internal_scope the
// row sets, under the s15 chain, at system/handler/{pattern}.
func f4aRegister(c *PeerClient, chain selfChain, pattern, manifestPattern string, internal, requested []types.GrantEntry) (uint, string, *types.RegisterResultData, error) {
	reqEnt, err := types.RegisterRequestData{RequestedScope: requested, Manifest: types.HandlerManifestData{
		Pattern: manifestPattern, Name: pattern,
		Operations:     map[string]types.HandlerOperationSpec{"compute": {InputType: "primitive/any", OutputType: "primitive/any"}},
		ExpressionPath: pattern + "/expr",
		InternalScope:  internal,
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

func probeF3aRequestedScope(ctx context.Context, c *PeerClient, stamp string) CheckOutcome {
	chain, err := s15Chain(c)
	if err != nil {
		return FailCheck("mint the registering link: " + err.Error())
	}
	pattern := "app/f3a-" + stamp
	internal := []types.GrantEntry{treeGetGrant("system/type/*")}
	requested := []types.GrantEntry{treeGetGrant("system/type/primitive/*")}
	st, code, res, err := f4aRegister(c, chain, pattern, pattern, internal, requested)
	if err != nil || st != 200 || res == nil {
		return FailCheck(fmt.Sprintf("register with requested_scope within the caller answered %d/%q (%v), want 200", st, code, err))
	}
	defer func() { _ = unregisterHandler(ctx, c, string(c.RemotePeerID()), pattern) }()
	g := res.Grant.Grants
	if len(g) != 1 || len(g[0].Resources.Include) != 1 || g[0].Resources.Include[0] != "system/type/primitive/*" {
		return FailCheck(fmt.Sprintf("the handler's grant.grants are %+v, want exactly requested_scope (tree:get system/type/primitive/*), not the manifest's internal_scope system/type/* (%s)", g, f3aRef))
	}
	return PassCheck("grant.grants = requested_scope (system/type/primitive/*), not the manifest's internal_scope (system/type/*)")
}

func probeF4aManifestPattern(ctx context.Context, c *PeerClient, stamp string) CheckOutcome {
	chain, err := s15Chain(c)
	if err != nil {
		return FailCheck("mint the registering link: " + err.Error())
	}
	peer := string(c.RemotePeerID())
	mine := "local/f4a-" + stamp
	st, code, _, err := f4aRegister(c, chain, mine, "system/tree", nil, nil)
	if err != nil && st == 0 {
		return FailCheck("send: " + err.Error())
	}
	if st != 400 || code != "manifest_pattern_mismatch" {
		if st == 200 {
			_ = unregisterHandler(ctx, c, peer, mine)
		}
		return FailCheck(fmt.Sprintf("register at system/handler/%s with manifest.pattern \"system/tree\": answered %d/%q, want 400/\"manifest_pattern_mismatch\" (%s)", mine, st, code, f4aRef))
	}
	if bound, err := treeGetExistsClient(ctx, c, "system/handler/"+mine); err != nil {
		return FailCheck("read back system/handler/" + mine + ": " + err.Error())
	} else if bound {
		return FailCheck("the refused register bound a manifest at system/handler/" + mine + " (" + f4aRef + ")")
	}
	// Arm (b): no manifest.pattern installs at the resource's pattern.
	b := mine + "-b"
	st, code, _, err = f4aRegister(c, chain, b, "", nil, nil)
	if err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("arm (b): register at system/handler/%s with no manifest.pattern answered %d/%q (%v), want 200 (%s)", b, st, code, err, f4aRef))
	}
	defer func() { _ = unregisterHandler(ctx, c, peer, b) }()
	if bound, err := treeGetExistsClient(ctx, c, "system/handler/"+b); err != nil {
		return FailCheck("arm (b): read back: " + err.Error())
	} else if !bound {
		return FailCheck("arm (b): register answered 200 but nothing is bound at system/handler/" + b + " (" + f4aRef + ")")
	}
	return PassCheck(fmt.Sprintf("manifest.pattern \"system/tree\" at system/handler/%s → 400/\"manifest_pattern_mismatch\", nothing bound; no manifest.pattern → installed at system/handler/%s", mine, b))
}

func probeF6aAbsentFieldCompared(client *PeerClient) CheckOutcome {
	allow, err := ecf.Encode(map[string]any{"f6a_allowance": uint64(1)})
	if err != nil {
		return FailCheck("encode allowances: " + err.Error())
	}
	plain := validChainCaps(nil, 1)[0].grant
	withAllow := plain
	withAllow.Allowances = cbor.RawMessage(allow)
	exp := uint64(time.Now().UnixMilli()) + 10*60_000
	arms := []struct {
		name, ctlName string
		deny, admit   []chainCap
	}{
		{
			// The control cannot be both links carrying the key: the first
			// link is delegated from the connection cap, which carries no
			// allowances, so it adds the key too. The same chain without it
			// is the control (as query's deleg_add_allowance_key).
			"a child adding an allowances key its parent lacks", "the same chain with no allowances",
			[]chainCap{{grant: plain}, {grant: withAllow}},
			[]chainCap{{grant: plain}, {grant: plain}},
		},
		{
			"a child with no expires_at under a parent expiring in 10 min", "the child expiring with its parent",
			[]chainCap{{grant: plain, expiresAt: &exp}, {grant: plain, noExpiry: true}},
			[]chainCap{{grant: plain, expiresAt: &exp}, {grant: plain, expiresAt: &exp}},
		},
	}
	var seen []string
	for _, a := range arms {
		env, _, err := buildSelfChainExecute(client, a.admit, serverTreeURI(client), "get", admitResource())
		if err != nil {
			return FailCheck("build control: " + err.Error())
		}
		if ctl := admitOutcome(client, env, "control: "+a.ctlName); ctl.Severity != Pass {
			return FailCheck("the arm cannot discriminate: " + ctl.Message)
		}
		env, _, err = buildSelfChainExecute(client, a.deny, serverTreeURI(client), "get", admitResource())
		if err != nil {
			return FailCheck("build: " + err.Error())
		}
		st, code, err := sendChainStatus(client, env)
		if err != nil {
			return FailCheck(a.name + ": " + err.Error())
		}
		if st != 403 || code != "capability_denied" {
			return FailCheck(fmt.Sprintf("%s: answered %d/%q, want 403/\"capability_denied\" (%s)", a.name, st, code, f6aRef))
		}
		seen = append(seen, a.name+" → 403; control "+a.ctlName+" admitted")
	}
	return PassCheck(fmt.Sprintf("%s; %s", seen[0], seen[1]))
}
