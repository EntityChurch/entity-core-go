package revision

import (
	"context"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"
)

// handleFindAncestor implements the find-ancestor operation per EXTENSION-REVISION v2.1.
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

	// Both versions are admitted in the prefix's history (admitVersion); an
	// inadmissible one answers as a version not held — no common ancestor.
	result := types.RevisionAncestorResultData{}
	if admitVersion(hctx, params.Prefix, ph, params.VersionA, nil) && admitVersion(hctx, params.Prefix, ph, params.VersionB, nil) {
		if ancestor, found := findCommonAncestor(hctx.Store, params.VersionA, params.VersionB); found {
			result.Ancestor = ancestor
		}
	}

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
