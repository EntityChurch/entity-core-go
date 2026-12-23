package continuation

import (
	"context"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// --- resume operation (spec §3.7) ---

// handleResume implements the resume operation, as EXTENSION-CONTINUATION
// §3.7 and the resume draft (PROPOSAL-EXTENSION-CONTINUATION-A-RESUME-IS-
// JUDGED-BEFORE-IT-CONSUMES-KEEPS-ITS-CHAIN-AND-MINTS-ITS-DELIVERY-TOKEN,
// DRAFT 1) state it: the suspended path, then the request judged, then the
// entry read; the EXECUTE rebuilt with the request's bounds member by member
// on the suspended chain (R2), the resolution merged as §2.1's Merge mode
// (R3), and a deliver_to's token minted (R4). Every refusal is above the
// delete, so a refused resume leaves the entry for a corrected one (R1). It
// answers the dispatch's response (R5).
func (h *Handler) handleResume(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if hctx == nil || hctx.Store == nil || hctx.LocationIndex == nil {
		return handler.NewErrorResponse(500, "internal_error", "missing store or location index")
	}

	// Step 1: the suspended path, from the EFFECTIVE set (§5.2): none →
	// 400 path_required, more than one → ambiguous_resource, a pattern →
	// malformed_resource. It was invalid_params for an absent resource.
	path, resp := hctx.ResourceSubject("resume")
	if resp != nil {
		return resp, nil
	}

	// Step 2 (R1): judge the request before any suspended state is read.
	resumeReq, resp := judgeResumeRequest(req.Params)
	if resp != nil {
		return resp, nil
	}

	// Step 3: read the suspended entity.
	contentHash, ok := hctx.LocationIndex.Get(path)
	if !ok {
		return handler.NewErrorResponse(404, "not_found", "no entity at path: "+path)
	}
	suspendedEntity, ok := hctx.Store.Get(contentHash)
	if !ok {
		return handler.NewErrorResponse(404, "not_found", "entity not in store")
	}
	if suspendedEntity.Type != types.TypeContinuationSuspended {
		return handler.NewErrorResponse(400, "not_suspended",
			fmt.Sprintf("entity at path is %s, not %s", suspendedEntity.Type, types.TypeContinuationSuspended))
	}
	suspended, err := types.ContinuationSuspendedDataFromEntity(suspendedEntity)
	if err != nil {
		return handler.NewErrorResponse(500, "internal_error", "decode suspended: "+err.Error())
	}

	// Step 4 (R2): bounds are the request's member by member, each absent
	// member the peer's default, and the chain is the suspended one's.
	bounds := h.resumeBounds(resumeReq.Bounds, suspended.ChainID)

	// Step 5 (R3): merge the resolution as §2.1's Merge mode.
	params := suspended.Params
	if resolutionPresent(resumeReq.Resolution) {
		params, err = shallowMergeResolution(suspended.Params, resumeReq.Resolution)
		if err != nil {
			return handler.NewErrorResponse(400, "invalid_params", err.Error())
		}
	}

	if hctx.Execute == nil {
		return handler.NewErrorResponse(500, "internal_error", "execute function not available")
	}
	paramsEntity, err := entity.NewEntity("primitive/any", params)
	if err != nil {
		return nil, fmt.Errorf("create params entity: %w", err)
	}

	var opts []handler.ExecuteOption
	if suspended.Resource != nil {
		opts = append(opts, handler.WithResource(suspended.Resource))
	}
	opts = append(opts, handler.WithBounds(bounds))
	// Resume is an operator-authorized fresh dispatch — often caused by a
	// chain_depth_exceeded suspension. It MUST root chain_depth at 0, or a
	// resumed chain re-suspends immediately (PROPOSAL-CONTINUATION-BOUNDS-
	// PROPAGATION §7). Fresh operator intent = fresh root, as a fresh external
	// trigger is. The chain id is not reset (R2).
	opts = append(opts, handler.WithChainDepth(0))

	// Core post-0.8.3.25 rev 14 S-15: resume is an operator-authorized fresh
	// dispatch (§3.7), so it runs under the resumer's presented capability —
	// as its level-1 gate and as the dispatched request's caller. Until rev 14
	// it ran under this handler's own grant, which was the whole-store
	// default: any holder of `resume` on a suspended path dispatched its
	// target with the peer's authority. The continuation handler declares no
	// reach of its own. A resume with no presented capability (the peer's own,
	// in-process) is checked against the handler's own grant, which is empty.
	//
	// The resumer's capability is read from hctx.CallerCapability, the
	// capability the resume request presented, and nowhere else: it is what
	// the dispatch presents, what bounds the deliver_to below, and the
	// window its token is minted in (R4).
	resumer := hctx.CallerCapability
	if !hctx.CallerCapability.ContentHash.IsZero() {
		opts = append(opts, handler.WithCapability(resumer), handler.WithCallerCapability(resumer))
	}

	// Step 6 (R4): a deliver_to carries a deliver_token, minted as §3.6 step
	// 4 mints (§3.6a), at the resumer's request and so bounded by the
	// resumer's capability (§6.2 Mints at a caller's request, rule 1): beyond
	// it is 403 scope_exceeds_authority. Bounded and minted before the delete,
	// so a refused mint leaves the entry resumable. The peer's own act is the
	// dispatch's explicit state, never the author (B-466).
	if resumeReq.DeliverTo != nil {
		if resp := boundDeliverTo(hctx, resumeReq.DeliverTo, resumer, hctx.PeerOwnAct()); resp != nil {
			return resp, nil
		}
		if hctx.MintDeliverToken == nil {
			return handler.NewErrorResponse(400, "missing_deliver_token",
				"resume deliver_to: this peer wires no deliver_token mint, so the delivery cannot be authorized (CONTINUATION §3.6a)")
		}
		opts = append(opts, handler.WithDeliverTo(resumeReq.DeliverTo))
		token, refused := hctx.MintDeliverToken(suspended.Target, opts...)
		if refused != nil {
			return refused, nil
		}
		opts = append(opts, handler.WithDeliverToken(token))
	}

	// Step 7: every refusal is above this line. Delete the suspended entity.
	// A failed unbind refuses the resume before it dispatches: the suspended
	// entity is still bound, and a second resume must not run it twice.
	if _, _, _, err := hctx.TreeRemove(path, "resume"); err != nil {
		return nil, err
	}
	hctx.Store.Remove(contentHash)

	// R5: resume answers the response of the dispatch it makes.
	return hctx.Execute(ctx, suspended.Target, suspended.Operation, paramsEntity, opts...)
}

// judgeResumeRequest judges params against system/continuation/resume-request
// (§2.6) through every type it names — bounds as system/bounds, deliver_to as
// system/delivery-spec — and a present resolution as a map (R3). Each fault is
// 400 invalid_params: core §5.2's member types stops at params.data, which is
// this handler's to judge.
func judgeResumeRequest(params entity.Entity) (types.ContinuationResumeRequestData, *handler.Response) {
	refuse := func(msg string) (types.ContinuationResumeRequestData, *handler.Response) {
		resp, _ := handler.NewErrorResponse(400, "invalid_params", msg)
		return types.ContinuationResumeRequestData{}, resp
	}
	var rr types.ContinuationResumeRequestData
	if len(params.Data) == 0 {
		return rr, nil
	}
	if !isCBORMap(params.Data) {
		return refuse("resume request is not a map (system/continuation/resume-request)")
	}
	if err := ecf.Decode(params.Data, &rr); err != nil {
		return refuse("resume request does not match system/continuation/resume-request: " + err.Error())
	}
	// A present deliver_to is a system/delivery-spec, whose uri is required.
	if rr.DeliverTo != nil && rr.DeliverTo.URI == "" {
		return refuse("resume request deliver_to has no uri (system/delivery-spec)")
	}
	if resolutionPresent(rr.Resolution) && !isCBORMap(rr.Resolution) {
		return refuse("resolution must be a map (CONTINUATION §2.1 Merge mode)")
	}
	return rr, nil
}

// resumeBounds is R2: each member the request's bounds carries, as carried (a
// present zero is a value); each it does not, the peer's default (core §5.9:
// ttl is this handler's chain seed; go has no budget default, so an absent
// budget stays absent); then chain_id is the suspended entry's, whatever the
// request carries (§3.10.5). chain_depth is rooted at 0 by the dispatch
// (WithChainDepth). A suspended entry with no chain_id takes a fresh one, as
// §5.9 defaults one — never the request's.
func (h *Handler) resumeBounds(requested *types.BoundsData, suspendedChainID string) *types.BoundsData {
	var b types.BoundsData
	if requested != nil {
		b = *requested
	}
	if b.TTL == nil {
		seed := h.chainTTLSeed
		b.TTL = &seed
	}
	b.ChainDepth = nil
	b.ChainID = suspendedChainID
	if b.ChainID == "" {
		b.ChainID = generateChainID()
	}
	return &b
}

// --- abandon operation (spec §3.8) ---

// handleAbandon implements the abandon operation.
func (h *Handler) handleAbandon(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if hctx == nil || hctx.Store == nil || hctx.LocationIndex == nil {
		return handler.NewErrorResponse(500, "internal_error", "missing store or location index")
	}

	// The suspended path, from the EFFECTIVE set (§3.8, §5.2): none →
	// 400 path_required, more than one → ambiguous_resource, a pattern →
	// malformed_resource.
	path, resp := hctx.ResourceSubject("abandon")
	if resp != nil {
		return resp, nil
	}

	// Read entity and verify it's a suspended continuation.
	contentHash, ok := hctx.LocationIndex.Get(path)
	if !ok {
		return handler.NewErrorResponse(404, "not_found", "no entity at path: "+path)
	}
	ent, ok := hctx.Store.Get(contentHash)
	if !ok {
		return handler.NewErrorResponse(404, "not_found", "entity not in store")
	}
	if ent.Type != types.TypeContinuationSuspended {
		return handler.NewErrorResponse(400, "not_suspended",
			fmt.Sprintf("entity at path is %s, not %s", ent.Type, types.TypeContinuationSuspended))
	}

	if _, _, _, err := hctx.TreeRemove(path, "abandon"); err != nil {
		return nil, err
	}
	hctx.Store.Remove(contentHash)

	// R5: abandon answers {abandoned: true, path}, untyped (§3.1 declares no
	// output type).
	resultRaw, _ := ecf.Encode(map[string]interface{}{"abandoned": true, "path": path})
	resultEntity, _ := entity.NewEntity("primitive/any", cbor.RawMessage(resultRaw))
	return &handler.Response{Status: 200, Result: resultEntity}, nil
}
