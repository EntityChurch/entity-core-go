package validate

import (
	"context"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/types"
)

// system/handler:register reads its install path as
// effective_targets(EXECUTE.resource, local_peer_id)[0] (core §6.2), and
// §6.2 names the two error inputs: zero effective targets → 400
// path_required, a single pattern target → 400 malformed_resource. Keystone
// found all five of its generated peers answering ambiguous_resource for
// both, and no row measured it (arch ROUTING-2026-11-03-g §7, keystone
// ROUTING-2026-11-03-a §2): a MUST without a check is a rule nobody
// measures.
const (
	rowRegisterNoTarget      = "register_zero_effective_targets_path_required"
	rowRegisterPatternTarget = "register_pattern_target_malformed_resource"
)

func addRegisterCardinalityRows(r *CheckRunner, ctx context.Context, client *PeerClient) {
	r.Declare(rowRegisterNoTarget, "ENTITY-CORE-PROTOCOL §6.2, §3.3 — system/handler:register with targets:[P] exclude:[P] (zero effective targets) → 400 path_required, and nothing is installed at P")
	r.Declare(rowRegisterPatternTarget, "ENTITY-CORE-PROTOCOL §6.2, §3.3 — system/handler:register whose single effective target is a pattern (system/handler/validate-regcard-*) → 400 malformed_resource")

	pattern := "validate-regcard-" + client.RemotePeerID().String()[len(client.RemotePeerID().String())-6:]
	req, err := types.RegisterRequestData{Manifest: types.HandlerManifestData{
		Pattern: pattern,
		Name:    pattern,
		Operations: map[string]types.HandlerOperationSpec{
			"compute": {InputType: "primitive/any", OutputType: "primitive/any"},
		},
		InternalScope: []types.GrantEntry{},
	}, RequestedScope: []types.GrantEntry{}}.ToEntity()
	uri := fmt.Sprintf("entity://%s/system/handler", client.RemotePeerID())
	send := func(res *types.ResourceTarget) (uint, string, error) {
		if err != nil {
			return 0, "", fmt.Errorf("build register-request: %w", err)
		}
		resp, env, _, serr := client.SendExecuteRaw(ctx, uri, "register", req, res)
		if serr != nil {
			return 0, "", serr
		}
		_, code, _, _ := extractStatusAndCode(env)
		return resp.Status, code, nil
	}
	target := "system/handler/" + pattern

	r.Run(rowRegisterNoTarget, func() CheckOutcome {
		st, code, err := send(&types.ResourceTarget{Targets: []string{target}, Exclude: []string{target}})
		if err != nil {
			return fixtureFail(err)
		}
		if st == 200 {
			_ = unregisterHandler(ctx, client, client.RemotePeerID().String(), pattern)
			return FailCheck("register with zero effective targets answered 200: it installed at a target the caller excluded")
		}
		if st != 400 || code != "path_required" {
			return FailCheck(fmt.Sprintf("register with zero effective targets answered %d %q; want 400 path_required (§6.2)", st, code))
		}
		return PassCheck("register, targets:[P] exclude:[P] → 400 path_required")
	})
	r.Run(rowRegisterPatternTarget, func() CheckOutcome {
		st, code, err := send(&types.ResourceTarget{Targets: []string{"system/handler/validate-regcard-*"}})
		if err != nil {
			return fixtureFail(err)
		}
		if st != 400 || code != "malformed_resource" {
			return FailCheck(fmt.Sprintf("register whose single target is a pattern answered %d %q; want 400 malformed_resource (§6.2)", st, code))
		}
		return PassCheck("register with a pattern target → 400 malformed_resource")
	})
}
