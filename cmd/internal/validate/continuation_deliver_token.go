package validate

// B-9 (CONTINUATION §3.6a scope MUST): the result deliver_token a host peer P
// mints for a continuation's deliver_to grants exactly one handler, one path
// and one operation. The token is minted by the inbox's host for its own
// inbox and presented back to that host, so handler_of(deliver_to.uri) is one
// value P itself resolves; a token naming two handlers is a standing grant
// over P's inbox namespace, not the authorization of one delivery.
//
// The harness plays the SERVICING peer. It installs on P a continuation whose
// target is the harness's own system/validate/echo, with deliver_to into P's
// inbox, under a dispatch_capability rooted at the harness and granted to P
// (§4.2 case 3: the target mints it). An advance makes P dispatch the EXECUTE
// to the harness over the connection the harness dialed (V7 §6.11 reentry),
// and §3.6a's transport rule puts the token and its chain in that EXECUTE's
// `included`. The harness reads the token from exactly there — what P sent the
// peer that will author the delivery — never from P's store or P's account of
// it.

import (
	"context"
	"fmt"
	"strings"
	"time"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/conformance"
)

// deliverTokenWait bounds how long the row waits for P's advance to reach the
// harness. The row sets its own deadline; it does not borrow the suite's.
const deliverTokenWait = 10 * time.Second

func runContinuationDeliverTokenScope(ctx context.Context, client *PeerClient, r *CheckRunner) {
	// Declared in runContinuations, so the register attributes it.
	r.Run("deliver_token_names_one_handler_path_operation", func() CheckOutcome {
		if out, ok := r.Require("inbox_handler_present", "continuation_handler_present"); !ok {
			return out
		}
		if !client.bgReader {
			return FailCheck("rig cannot be built: this harness transport holds no persistent socket, so P cannot reach the harness as the servicing peer (V7 §6.11 reentry) and the dispatched EXECUTE is not observable")
		}

		peer := string(client.RemotePeerID())
		harness := client.identityPeerIDString()
		nonce := fmt.Sprintf("%d", time.Now().UnixNano())
		contPath := "system/inbox/validate-b9-cont-" + nonce
		deliverPath := "system/inbox/validate-b9-result-" + nonce
		deliverTo := &types.DeliverySpec{URI: "entity://" + peer + "/" + deliverPath, Operation: "receive"}
		// handler_of(deliver_to.uri): the deliver_to path is under P's inbox,
		// whose handler inbox_handler_present read at system/handler/system/inbox.
		wantHandler := "system/inbox"
		wantPath := "/" + peer + "/" + deliverPath

		// The dispatch_capability: rooted at the harness (the target peer),
		// granted to P (the peer that authors the dispatch), scoped to the
		// harness's echo — §4.2 case 3, the shape the §7a.2a reentry rows use.
		dcap, harnessID, dsig, err := client.MintReentryCapability()
		if err != nil {
			return FailCheck("rig cannot be built: mint the harness-rooted dispatch_capability: " + err.Error())
		}
		one := uint64(1)
		contEnt, err := types.ContinuationData{
			Target:              "entity://" + harness + "/" + conformance.PatternEcho,
			Operation:           "echo",
			DeliverTo:           deliverTo,
			DispatchCapability:  dcap.ContentHash,
			RemainingExecutions: &one,
		}.ToEntity()
		if err != nil {
			return FailCheck("rig cannot be built: build continuation: " + err.Error())
		}
		extras := map[hash.Hash]entity.Entity{
			dcap.ContentHash:      dcap,
			dsig.ContentHash:      dsig,
			harnessID.ContentHash: harnessID,
		}
		env, _, err := client.SendInstall(ctx, contPath, contEnt, extras)
		if err != nil {
			return FailCheck("rig cannot be built: install the continuation on P: " + err.Error())
		}
		if rd, _ := types.ExecuteResponseDataFromEntity(env.Root); rd.Status != 200 {
			return FailCheck(fmt.Sprintf("rig cannot be built: install of a continuation targeting the harness with deliver_to %s returned %d %s", deliverTo.URI, rd.Status, errorCodeOf(rd)))
		}

		st := client.ArmReentryEcho()
		defer client.DisarmReentryEcho()

		result, _ := ecf.Encode(map[string]interface{}{"b9": nonce})
		advCtx, cancel := context.WithTimeout(ctx, deliverTokenWait)
		defer cancel()
		advEnv, _, advErr := client.SendAdvance(advCtx, contPath, result, nil)

		// The dispatch reaches the harness while the advance is in flight, or
		// after it if P dispatches asynchronously: wait, bounded.
		var served entity.Envelope
		var exec types.ExecuteData
		found := false
		deadline := time.Now().Add(deliverTokenWait)
		for !found && time.Now().Before(deadline) {
			for _, e := range st.Served() {
				d, derr := types.ExecuteDataFromEntity(e.Root)
				if derr == nil && d.DeliverTo != nil && d.DeliverTo.URI == deliverTo.URI {
					served, exec, found = e, d, true
					break
				}
			}
			if !found {
				time.Sleep(100 * time.Millisecond)
			}
		}
		if !found {
			adv := "no response"
			if advErr != nil {
				adv = advErr.Error()
			} else if rd, derr := types.ExecuteResponseDataFromEntity(advEnv.Root); derr == nil {
				adv = fmt.Sprintf("%d %s", rd.Status, errorCodeOf(rd))
			}
			return FailCheck(fmt.Sprintf("P never dispatched the continuation's EXECUTE with deliver_to %s to the harness within %s (%d EXECUTEs served; advance answered %s)", deliverTo.URI, deliverTokenWait, st.Hits(), adv))
		}

		if exec.DeliverTo.Operation != deliverTo.Operation {
			return FailCheck(fmt.Sprintf("the dispatched deliver_to names operation %q, the continuation's is %q", exec.DeliverTo.Operation, deliverTo.Operation))
		}
		if exec.DeliverToken.IsZero() {
			return FailCheck("§3.6a: the dispatched EXECUTE carries deliver_to but no deliver_token")
		}
		tok, ok := served.Included[exec.DeliverToken]
		if !ok {
			return FailCheck(fmt.Sprintf("§3.6a transport: the deliver_token %s is not in the dispatched EXECUTE's included", exec.DeliverToken))
		}
		if err := entity.VerifyIncludedKeyBinding(map[hash.Hash]entity.Entity{exec.DeliverToken: tok}); err != nil {
			return FailCheck("the included deliver_token is not bound to its key: " + err.Error())
		}
		td, err := types.CapabilityTokenDataFromEntity(tok)
		if err != nil {
			return FailCheck(fmt.Sprintf("the included deliver_token (%s) does not decode as a capability: %v", tok.Type, err))
		}
		if len(td.Grants) != 1 {
			return FailCheck(fmt.Sprintf("§3.6a scope MUST: the deliver_token carries %d grant entries, want exactly one: %s", len(td.Grants), describeGrants(td.Grants)))
		}
		g := td.Grants[0]
		canon := func(p string) string {
			if strings.HasPrefix(p, "/") {
				return p
			}
			return "/" + peer + "/" + p // a token resource reads in its granter's frame; P is the granter
		}
		var bad []string
		if len(g.Handlers.Include) != 1 || g.Handlers.Include[0] != wantHandler {
			bad = append(bad, fmt.Sprintf("handlers %v, want exactly [%s]", g.Handlers.Include, wantHandler))
		}
		if len(g.Resources.Include) != 1 || canon(g.Resources.Include[0]) != wantPath {
			bad = append(bad, fmt.Sprintf("resources %v, want exactly [%s]", g.Resources.Include, wantPath))
		}
		if len(g.Operations.Include) != 1 || g.Operations.Include[0] != deliverTo.Operation {
			bad = append(bad, fmt.Sprintf("operations %v, want exactly [%s]", g.Operations.Include, deliverTo.Operation))
		}
		if len(bad) > 0 {
			return FailCheck("§3.6a scope MUST: the deliver_token P sent the servicing peer does not grant exactly one handler, one path and one operation: " + strings.Join(bad, "; "))
		}
		return PassCheck(fmt.Sprintf("the deliver_token in the dispatched EXECUTE's included grants exactly %s : %s : %s", wantHandler, wantPath, deliverTo.Operation))
	})
}

// describeGrants renders a grant list's three include dimensions for a FAIL
// message.
func describeGrants(gs []types.GrantEntry) string {
	parts := make([]string, 0, len(gs))
	for _, g := range gs {
		parts = append(parts, fmt.Sprintf("{handlers %v resources %v operations %v}", g.Handlers.Include, g.Resources.Include, g.Operations.Include))
	}
	return strings.Join(parts, ", ")
}

// errorCodeOf is a response's error code for a FAIL message, or "" when it
// carries none.
func errorCodeOf(rd types.ExecuteResponseData) string {
	code, _ := decodeResultErrorCode(rd)
	return code
}

// B-9's install half (rust ROUTING-2026-11-09-a G-R09a-2): a deliver_to naming
// a pattern — a `*` in its path, or operation `*` — asks for a deliver_token
// over a pattern, which §3.6a's scope MUST forbids, so install refuses it
// 403 scope_exceeds_authority and binds nothing. deliver_token_names_one_
// handler_path_operation drives a literal deliver_to only, and passed at a
// seat where the defect was live; this row is the wire arm for the pattern.
//
// Control: the same rig with a literal deliver_to installs (200). The pattern
// arms differ from it in deliver_to alone, so a refusal is the pattern's.
func runContinuationDeliverToPatternRefused(ctx context.Context, client *PeerClient, r *CheckRunner) {
	r.Run("deliver_to_naming_a_pattern_is_refused_at_install", func() CheckOutcome {
		if out, ok := r.Require("inbox_handler_present", "continuation_handler_present"); !ok {
			return out
		}
		peer := string(client.RemotePeerID())
		harness := client.identityPeerIDString()
		nonce := fmt.Sprintf("%d", time.Now().UnixNano())
		inbox := "entity://" + peer + "/system/inbox/validate-b9p-" + nonce

		install := func(arm string, dt *types.DeliverySpec) (uint, string, string, error) {
			dcap, harnessID, dsig, err := client.MintReentryCapability()
			if err != nil {
				return 0, "", "", fmt.Errorf("mint the harness-rooted dispatch_capability: %w", err)
			}
			one := uint64(1)
			contEnt, err := types.ContinuationData{
				Target:              "entity://" + harness + "/" + conformance.PatternEcho,
				Operation:           "echo",
				DeliverTo:           dt,
				DispatchCapability:  dcap.ContentHash,
				RemainingExecutions: &one,
			}.ToEntity()
			if err != nil {
				return 0, "", "", fmt.Errorf("build continuation: %w", err)
			}
			contPath := "system/inbox/validate-b9p-cont-" + arm + "-" + nonce
			env, _, err := client.SendInstall(ctx, contPath, contEnt, map[hash.Hash]entity.Entity{
				dcap.ContentHash:      dcap,
				dsig.ContentHash:      dsig,
				harnessID.ContentHash: harnessID,
			})
			if err != nil {
				return 0, "", contPath, fmt.Errorf("install: %w", err)
			}
			rd, err := types.ExecuteResponseDataFromEntity(env.Root)
			if err != nil {
				return 0, "", contPath, fmt.Errorf("decode install response: %w", err)
			}
			return rd.Status, errorCodeOf(rd), contPath, nil
		}

		status, code, _, err := install("literal", &types.DeliverySpec{URI: inbox + "/result", Operation: "receive"})
		if err != nil {
			return FailCheck("rig cannot be built: control arm: " + err.Error())
		}
		if status != 200 {
			return FailCheck(fmt.Sprintf("rig cannot be built: the control install with a literal deliver_to answered %d %s, want 200; the pattern arms would not discriminate", status, code))
		}

		arms := []struct {
			name string
			dt   *types.DeliverySpec
		}{
			{"path", &types.DeliverySpec{URI: inbox + "/*", Operation: "receive"}},
			{"operation", &types.DeliverySpec{URI: inbox + "/result", Operation: "*"}},
		}
		var bad []string
		for _, a := range arms {
			status, code, contPath, err := install(a.name, a.dt)
			if err != nil {
				return FailCheck(fmt.Sprintf("rig cannot be built: %s arm: %v", a.name, err))
			}
			if status != 403 || code != "scope_exceeds_authority" {
				bad = append(bad, fmt.Sprintf("deliver_to %s %s answered %d %s, want 403 scope_exceeds_authority", a.dt.URI, a.dt.Operation, status, code))
			}
			if _, _, gerr := client.TreeGet(ctx, contPath); gerr == nil {
				bad = append(bad, fmt.Sprintf("deliver_to %s %s: a continuation is bound at %s after the install", a.dt.URI, a.dt.Operation, contPath))
			} else if !strings.Contains(gerr.Error(), "status 404") {
				return FailCheck(fmt.Sprintf("cannot read whether the %s arm bound anything at %s: %v", a.name, contPath, gerr))
			}
		}
		if len(bad) > 0 {
			return FailCheck("§3.6a scope MUST: " + strings.Join(bad, "; "))
		}
		return PassCheck("a deliver_to with a `*` in its path, and one with operation `*`, are each refused 403 scope_exceeds_authority at install and bind nothing; the same install with a literal deliver_to answers 200")
	})
}
