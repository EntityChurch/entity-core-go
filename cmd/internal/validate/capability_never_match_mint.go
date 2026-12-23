package validate

import (
	"context"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/types"
)

// ENTITY-CORE-PROTOCOL §1.4 ("The bare form */rest is refused at admission
// and at mint (400 invalid_path)") and §5.4 ("a capability carrying an
// unmatchable PATH-SCOPE pattern is INVALID [MUST]. At mint ... a capability
// any of whose handlers or resources scope patterns canonicalizes to
// NEVER_MATCH MUST be refused — 400 invalid_path at an authoring surface
// (§6.2 request / delegate)"). The exclude arm is the security one: an
// exclude that matches nothing carves out nothing, so the minted grant is
// wider than its author wrote. No row drove a mint (keystone -08-e
// G-K08e-10; CORE-EXCLUDE-UNMATCHABLE-1's second arm). Driven at request:
// delegate is same-peer only, and a remote caller gets 501 before its
// params.
const (
	rowRequestNeverMatch400 = "request_never_match_pattern_400_invalid_path"
	requestNeverMatchRef    = "ENTITY-CORE-PROTOCOL §1.4, §5.4 (a capability whose handlers or resources pattern canonicalizes to NEVER_MATCH is refused at an authoring surface, 400 invalid_path), §6.2 request; ENTITY-CORE-CONFORMANCE-SUITE §7 CORE-EXCLUDE-UNMATCHABLE-1 second arm — request for the caller's own grant with */x as its resources include, appended to its resources exclude, or as its handlers include: each 400 invalid_path; control: /*/x appended to the exclude, 200"
)

func runRequestNeverMatchRow(ctx context.Context, r *CheckRunner, client *PeerClient, uri string) {
	r.Declare(rowRequestNeverMatch400, requestNeverMatchRef)
	r.Run(rowRequestNeverMatch400, func() CheckOutcome {
		grants := client.Grants()
		if len(grants) == 0 {
			return SkipCheck("no authenticated grants to request from")
		}
		base := grants[0]
		with := func(edit func(*types.GrantEntry)) types.GrantEntry {
			g := base
			g.Handlers = types.CapabilityScope{Include: append([]string(nil), base.Handlers.Include...), Exclude: append([]string(nil), base.Handlers.Exclude...)}
			g.Resources = types.CapabilityScope{Include: append([]string(nil), base.Resources.Include...), Exclude: append([]string(nil), base.Resources.Exclude...)}
			edit(&g)
			return g
		}
		ask := func(g types.GrantEntry) (uint, string, error) {
			params, err := types.CapabilityRequestData{Grants: []types.GrantEntry{g}}.ToEntity()
			if err != nil {
				return 0, "", err
			}
			env, _, err := client.SendExecute(ctx, uri, "request", params, nil)
			if err != nil {
				return 0, "", err
			}
			st, code, _, err := extractStatusAndCode(env)
			return st, code, err
		}
		st, code, err := ask(with(func(g *types.GrantEntry) {
			g.Resources.Exclude = append(g.Resources.Exclude, "/*/validate-never-match-control")
		}))
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		if st != 200 {
			return FailCheck(fmt.Sprintf("control: request for the caller's own grant with /*/validate-never-match-control excluded answered %d/%q, want 200 — the row is not driven", st, code))
		}
		var seen []string
		for _, arm := range []struct {
			name string
			edit func(*types.GrantEntry)
		}{
			{"resources include */x", func(g *types.GrantEntry) { g.Resources.Include = []string{"*/validate-never-match"} }},
			{"*/x appended to resources exclude", func(g *types.GrantEntry) {
				g.Resources.Exclude = append(g.Resources.Exclude, "*/validate-never-match")
			}},
			{"handlers include */x", func(g *types.GrantEntry) { g.Handlers.Include = []string{"*/validate-never-match"} }},
		} {
			st, code, err := ask(with(arm.edit))
			if err != nil {
				return FailCheck(arm.name + ": " + err.Error())
			}
			if st != 400 || code != "invalid_path" {
				return FailCheck(fmt.Sprintf("%s: request answered %d/%q, want 400 invalid_path — the pattern canonicalizes to NEVER_MATCH, which makes the capability invalid at mint (%s)", arm.name, st, code, requestNeverMatchRef))
			}
			seen = append(seen, arm.name)
		}
		return PassCheck(fmt.Sprintf("%v: each 400 invalid_path; control 200", seen))
	})
}
