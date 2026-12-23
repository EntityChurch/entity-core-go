package validate

import (
	"context"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/conformance"
)

const (
	rowInstallCaveat1 = "install_caveat_1_a_deliver_to_under_a_dispatch_capability_that_denies_a_child_is_refused_at_install"
	installCaveat1Ref = "EXTENSION-CONTINUATION §3.2 and §3.6b as the resume draft's Am. 2 section 10.2 states it, row INSTALL-CAVEAT-1 (py SA-PY-178; core -N rule 4) — install of a continuation with a deliver_to on the host's own inbox, whose dispatch_capability carries {no_delegation: true}: 403 capability_denied and nothing is stored, since every advance mints its deliver_token as a child of the dispatch_capability and would refuse it where the caller cannot see it. Control: the same install with the same dispatch_capability without the caveat → 200, installed"
)

// probeInstallCaveat1 is INSTALL-CAVEAT-1: INSTALL-DELIVER-1's install with
// the deliver_to on the host's own inbox, the dispatch_capability's only
// variable its delegation_caveats.
func probeInstallCaveat1(ctx context.Context, r *CheckRunner, client *PeerClient) CheckOutcome {
	if out, ok := r.Require("inbox_handler_present", "continuation_handler_present"); !ok {
		return out
	}
	harness := client.identityPeerIDString()
	peer := string(client.RemotePeerID())
	n := resumeRowNonce()
	install := func(contPath, deliverURI string, noDelegation bool) (types.ExecuteResponseData, error) {
		var tokenEdit func(m map[interface{}]interface{})
		if noDelegation {
			tokenEdit = func(m map[interface{}]interface{}) {
				m["delegation_caveats"] = map[interface{}]interface{}{"no_delegation": true}
			}
		}
		dcap, harnessID, dsig, err := client.mintReentryCapToken([]string{"echo"}, nil, tokenEdit, client.keypair, client.identityEntity)
		if err != nil {
			return types.ExecuteResponseData{}, fmt.Errorf("rig cannot be built: mint the harness-rooted dispatch_capability: %w", err)
		}
		one := uint64(1)
		contEnt, err := types.ContinuationData{
			Target:              "entity://" + harness + "/" + conformance.PatternEcho,
			Operation:           "echo",
			DispatchCapability:  dcap.ContentHash,
			RemainingExecutions: &one,
			DeliverTo:           &types.DeliverySpec{URI: deliverURI, Operation: "receive"},
		}.ToEntity()
		if err != nil {
			return types.ExecuteResponseData{}, err
		}
		env, _, err := client.SendInstall(ctx, contPath, contEnt, map[hash.Hash]entity.Entity{
			dcap.ContentHash: dcap, dsig.ContentHash: dsig, harnessID.ContentHash: harnessID,
		})
		if err != nil {
			return types.ExecuteResponseData{}, err
		}
		return types.ExecuteResponseDataFromEntity(env.Root)
	}
	installed := func(contPath string) bool {
		ent, _, err := client.TreeGet(ctx, contPath)
		return err == nil && ent.Type == types.TypeContinuation
	}

	ctlPath := "system/inbox/validate-ic1-ctl-" + n
	defer cleanupPath(ctlPath, ctx, client)
	rd, err := install(ctlPath, "entity://"+peer+"/system/inbox/validate-ic1-ctl-dest-"+n, false)
	if err != nil {
		return FailCheck("control: " + err.Error())
	}
	if rd.Status != 200 || !installed(ctlPath) {
		return FailCheck(fmt.Sprintf("control: install under a dispatch_capability without delegation_caveats answered %d %q (installed %v), want 200 and installed — the refusal arm cannot be attributed to the caveat (%s)", rd.Status, errorCodeOf(rd), installed(ctlPath), installCaveat1Ref))
	}

	contPath := "system/inbox/validate-ic1-" + n
	defer cleanupPath(contPath, ctx, client)
	rd, err = install(contPath, "entity://"+peer+"/system/inbox/validate-ic1-dest-"+n, true)
	if err != nil {
		return FailCheck(err.Error())
	}
	if rd.Status != 403 || errorCodeOf(rd) != "capability_denied" {
		return FailCheck(fmt.Sprintf("install with a deliver_to under a dispatch_capability carrying no_delegation answered %d %q, want 403 capability_denied: every advance mints its deliver_token as a child of that chain (%s)", rd.Status, errorCodeOf(rd), installCaveat1Ref))
	}
	if installed(contPath) {
		return FailCheck("the refused install stored a continuation at " + contPath + " (" + installCaveat1Ref + ")")
	}
	return PassCheck("deliver_to under a dispatch_capability carrying no_delegation → 403 capability_denied, nothing stored; control without the caveat → installed")
}
