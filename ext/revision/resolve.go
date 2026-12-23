package revision

import (
	"context"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"
)

// handleResolve implements the resolve operation per EXTENSION-REVISION 4.0
// §4.4.5: over the record the live tree binds (pfResolve).
func (h *Handler) handleResolve(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if resp := checkContext(hctx); resp != nil {
		return resp, nil
	}

	var params types.RevisionResolveParamsData
	if len(req.Params.Data) > 0 {
		if err := ecf.Decode(req.Params.Data, &params); err != nil {
			resp, _ := handler.NewErrorResponse(400, "invalid_params", "could not decode resolve params")
			return resp, nil
		}
	}

	if params.Prefix == "" || params.Path == "" {
		resp, _ := handler.NewErrorResponse(400, "invalid_params", "prefix and path are required")
		return resp, nil
	}

	params.Prefix = resolvePrefix(params.Prefix, string(hctx.LocalPeerID))

	if resp := hctx.CheckCallerPath("resolve", params.Prefix); resp != nil {
		return resp, nil
	}

	// H-11 item 3: an apply left unfinished at this prefix completes before
	// the prefix is served.
	if resp := h.settlePrefix(hctx, params.Prefix); resp != nil {
		return resp, nil
	}

	if mutPfResolveRetired { // §4.4.5 as a mutation: the retired peer-local store read, which holds nothing
		resp, _ := handler.NewErrorResponse(404, "no_conflict", "no conflict at path: "+params.Path)
		return resp, nil
	}
	return pfResolve(hctx, params.Prefix, params.Path, params.Resolved), nil
}
