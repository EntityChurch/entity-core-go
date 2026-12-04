package continuation

import (
	"context"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// --- resume operation (spec §3.7) ---

// handleResume implements the resume operation.
func (h *Handler) handleResume(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if hctx == nil || hctx.Store == nil || hctx.LocationIndex == nil {
		return handler.NewErrorResponse(500, "internal_error", "missing store or location index")
	}

	// Decode resume request params.
	var resumeReq types.ContinuationResumeRequestData
	if len(req.Params.Data) > 0 {
		if err := ecf.Decode(req.Params.Data, &resumeReq); err != nil {
			return handler.NewErrorResponse(400, "invalid_params", "could not decode resume request")
		}
	}

	// Path comes from resource target.
	path := hctx.ExtractResourcePath()
	if path == "" {
		return handler.NewErrorResponse(400, "invalid_params", "resource target path is required")
	}

	// Read suspended entity.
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

	// Build params — merge resolution if provided.
	params := suspended.Params
	if len(resumeReq.Resolution) > 0 && len(params) > 0 {
		params, err = mergeResolution(params, resumeReq.Resolution)
		if err != nil {
			return handler.NewErrorResponse(400, "invalid_resolution", err.Error())
		}
	} else if len(resumeReq.Resolution) > 0 {
		params = resumeReq.Resolution
	}

	// A resume's deliver_to has this peer mint the same result deliver_token an
	// install's does, at the resumer's request, so it is bounded the same way
	// (§6.2 Mints at a caller's request, rule 1; §3.6a). Before the suspended
	// entity is consumed, so a refused resume leaves it resumable.
	if resumeReq.DeliverTo != nil && capability.AtCallersRequest(hctx.AuthorHash, hctx.LocalIdentityHash) {
		if resp := boundDeliverToByInstaller(hctx, resumeReq.DeliverTo); resp != nil {
			return resp, nil
		}
	}

	// Delete suspended entity.
	// A failed unbind refuses the resume before it dispatches: the suspended
	// entity is still bound, and a second resume must not run it twice.
	if _, _, _, err := hctx.TreeRemove(path, "resume"); err != nil {
		return nil, err
	}
	hctx.Store.Remove(contentHash)

	// Dispatch.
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
	if resumeReq.Bounds != nil {
		opts = append(opts, handler.WithBounds(resumeReq.Bounds))
	}
	// Resume is an operator-authorized fresh dispatch — often caused by a
	// chain_depth_exceeded suspension. It MUST root chain_depth at 0, or a
	// resumed chain re-suspends immediately (PROPOSAL-CONTINUATION-BOUNDS-
	// PROPAGATION §7). Fresh operator intent = fresh root, as a fresh external
	// trigger is. This also strips any stale chain_depth in resumeReq.Bounds.
	opts = append(opts, handler.WithChainDepth(0))
	if resumeReq.DeliverTo != nil {
		opts = append(opts, handler.WithDeliverTo(resumeReq.DeliverTo))
	}

	// Core post-0.8.3.25 rev 14 S-15: resume is an operator-authorized fresh
	// dispatch (§3.7), so it runs under the resumer's presented capability —
	// as its level-1 gate and as the dispatched request's caller. Until rev 14
	// it ran under this handler's own grant, which was the whole-store
	// default: any holder of `resume` on a suspended path dispatched its
	// target with the peer's authority. The continuation handler declares no
	// reach of its own. A resume with no presented capability (the peer's own,
	// in-process) is checked against the handler's own grant, which is empty.
	if !hctx.CallerCapability.ContentHash.IsZero() {
		opts = append(opts, handler.WithCapability(hctx.CallerCapability), handler.WithCallerCapability(hctx.CallerCapability))
	}

	return hctx.Execute(ctx, suspended.Target, suspended.Operation, paramsEntity, opts...)
}

// --- abandon operation (spec §3.7) ---

// handleAbandon implements the abandon operation.
func (h *Handler) handleAbandon(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if hctx == nil || hctx.Store == nil || hctx.LocationIndex == nil {
		return handler.NewErrorResponse(500, "internal_error", "missing store or location index")
	}

	// Path comes from resource target.
	path := hctx.ExtractResourcePath()
	if path == "" {
		return handler.NewErrorResponse(400, "invalid_params", "resource target path is required")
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

	resultRaw, _ := ecf.Encode(map[string]interface{}{"abandoned": true, "path": path})
	resultEntity, _ := entity.NewEntity("primitive/any", cbor.RawMessage(resultRaw))
	return &handler.Response{Status: 200, Result: resultEntity}, nil
}
