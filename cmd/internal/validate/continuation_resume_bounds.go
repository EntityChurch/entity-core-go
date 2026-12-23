package validate

import (
	"context"
	"fmt"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/types"
)

const (
	rowResumeBounds = "resume_dispatches_under_the_requests_bounds"
	resumeBoundsRef = "EXTENSION-CONTINUATION §3.7 resume: the reconstructed EXECUTE is dispatched with bounds = root_chain_depth_0(params.bounds or peer_defaults), and §2.6 resume-request.bounds; EXTENSION-COMPUTE §5.2 init_budget reads bounds.budget — a suspended compute eval of a three-operation expression, resumed with bounds {budget: 1}, answers compute/error budget_exhausted. Control: the same resumed with no bounds → 3"
)

// runResumeBoundsRow drives resume-request.bounds: nothing else in the check
// set sends it, so a peer that drops it passed every resume row.
func runResumeBoundsRow(ctx context.Context, r *CheckRunner, client *PeerClient) {
	r.Declare(rowResumeBounds, resumeBoundsRef)
	r.Run(rowResumeBounds, func() CheckOutcome {
		peerID := string(client.RemotePeerID())
		base := "system/validate/cont-test/resume-bounds"
		one, _ := types.ComputeLiteralData{Value: uint64(1)}.ToEntity()
		two, _ := types.ComputeLiteralData{Value: uint64(2)}.ToEntity()
		putCE(ctx, client, base+"/one", one)
		putCE(ctx, client, base+"/two", two)
		add, _ := types.ComputeArithmeticData{Op: "add", Left: one.ContentHash, Right: two.ContentHash}.ToEntity()
		expr := base + "/expr"
		if _, err := client.TreePut(ctx, expr, add); err != nil {
			return FailCheck("setup put: " + err.Error())
		}
		defer cleanupPath(expr, ctx, client)

		resume := func(arm string, bounds *types.BoundsData) (types.ExecuteResponseData, error) {
			params, _ := ecf.Encode(map[string]any{})
			suspended := types.ContinuationSuspendedData{
				Target:    fmt.Sprintf("entity://%s/system/compute", peerID),
				Operation: "eval",
				Resource:  &types.ResourceTarget{Targets: []string{fmt.Sprintf("/%s/%s", peerID, expr)}},
				Params:    cbor.RawMessage(params),
				Reason:    "validation_test",
				ChainID:   "validate-resume-bounds-" + arm,
				// required (CONTINUATION §2.6's suspended block)
				OriginalAuthor: client.IdentityEntity().ContentHash,
				SuspendedAt:    uint64(time.Now().UnixMilli()),
			}
			ent, err := suspended.ToEntity()
			if err != nil {
				return types.ExecuteResponseData{}, err
			}
			sp := "system/continuation/suspended/validate-resume-bounds-" + arm
			if _, err := client.TreePut(ctx, sp, ent); err != nil {
				return types.ExecuteResponseData{}, fmt.Errorf("write suspended: %w", err)
			}
			defer cleanupPath(sp, ctx, client)
			req, err := types.ContinuationResumeRequestData{Bounds: bounds}.ToEntity()
			if err != nil {
				return types.ExecuteResponseData{}, err
			}
			env, _, err := client.SendExecute(ctx, fmt.Sprintf("entity://%s/system/continuation", peerID), "resume", req,
				&types.ResourceTarget{Targets: []string{sp}})
			if err != nil {
				return types.ExecuteResponseData{}, err
			}
			return types.ExecuteResponseDataFromEntity(env.Root)
		}

		resp, err := resume("control", nil)
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		v, verr := decodeComputeValue(resp)
		if f, ok := toValidateFloat(v); resp.Status != 200 || verr != nil || !ok || f != 3 {
			return FailCheck(fmt.Sprintf("control: resume with no bounds answered %d, %v (%v); want the resumed eval's 3 — the row is not driven (%s)", resp.Status, v, verr, resumeBoundsRef))
		}

		budget := uint64(1)
		resp, err = resume("budget-1", &types.BoundsData{Budget: &budget})
		if err != nil {
			return FailCheck(err.Error())
		}
		code, cerr := decodeComputeErrorCodeAnyStatus(resp)
		if cerr != nil || code != "budget_exhausted" {
			v, _ := decodeComputeValue(resp)
			return FailCheck(fmt.Sprintf("resume with bounds {budget: 1} answered %d, error %q, value %v; want compute/error budget_exhausted — the request's bounds did not reach the resumed dispatch (%s)", resp.Status, code, v, resumeBoundsRef))
		}
		return PassCheck("resume with bounds {budget: 1} → budget_exhausted; with none → 3")
	})
}
