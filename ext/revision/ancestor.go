package revision

import (
	"context"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// handleFindAncestor implements the find-ancestor operation per EXTENSION-REVISION v2.1,
// returning the merge base FOLLOWING R-3 defines.
func (h *Handler) handleFindAncestor(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if resp := checkContext(hctx); resp != nil {
		return resp, nil
	}

	var params types.RevisionAncestorParamsData
	if len(req.Params.Data) > 0 {
		if err := ecf.Decode(req.Params.Data, &params); err != nil {
			resp, _ := handler.NewErrorResponse(400, "invalid_params", "could not decode ancestor params")
			return resp, nil
		}
	}

	// A-67 DRAFT 3 §12.2 (G-20a-3), kept by §13.1: `prefix` is required and
	// names the anchor; a request without one gets the answer a missing
	// required field gets.
	if params.Prefix == "" {
		resp, _ := handler.NewErrorResponse(400, "invalid_params", "prefix is required")
		return resp, nil
	}
	if params.VersionA.IsZero() || params.VersionB.IsZero() {
		resp, _ := handler.NewErrorResponse(400, "invalid_params", "version_a and version_b are required")
		return resp, nil
	}
	params.Prefix = resolvePrefix(params.Prefix, string(hctx.LocalPeerID))
	ph := PrefixHash(params.Prefix)

	if resp := hctx.CheckCallerPath("find-ancestor", params.Prefix); resp != nil {
		return resp, nil
	}
	if resp := historyRefusal(hctx, params.Prefix, "find-ancestor"); resp != nil {
		return resp, nil
	}

	// Both versions are admitted in the prefix's history (admitVersion) and
	// held. An inadmissible one answers as a version not held: 404
	// version_not_found, never "no ancestor" (A-67 DRAFT 3 Amendment 2 §14.1,
	// "one answer for not held, per object"; arch -21-r §5 — it was 200 with
	// a null ancestor). `null` is for two ADMITTED versions only.
	for _, v := range []hash.Hash{params.VersionA, params.VersionB} {
		if !admitVersion(hctx, params.Prefix, ph, v, nil) || !hctx.Store.Has(v) {
			resp, _ := handler.NewErrorResponse(404, "version_not_found", "version not found")
			return resp, nil
		}
	}
	// FOLLOWING R-3 (§3.3 item 2): find-ancestor returns the merge base, and
	// answers 409 shallow_history where the merge would (§11.3, §12.1). On a
	// criss-cross that is the virtual base's name (Am. 11 §22.4), computed
	// in scratch: a read stores nothing.
	base, err := resolveMergeBase(ctx, newScratchContent(hctx.Store), hctx, params.Prefix, params.VersionA, params.VersionB)
	if se, ok := err.(*shallowHistoryError); ok {
		return shallowHistory("find-ancestor", se.version), nil
	}
	if err != nil {
		return walkFailure("find-ancestor", err), nil
	}
	result := types.RevisionAncestorResultData{Ancestor: base.name}

	resultEntity, err := result.ToEntity()
	if err != nil {
		resp, _ := handler.NewErrorResponse(500, "internal_error", "failed to create result entity")
		return resp, nil
	}

	return &handler.Response{
		Status: 200,
		Result: resultEntity,
	}, nil
}
