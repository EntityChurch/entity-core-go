package revision

import (
	"context"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// handleCherryPick implements the cherry-pick operation per EXTENSION-REVISION v2.1.
func (h *Handler) handleCherryPick(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if resp := checkContext(hctx); resp != nil {
		return resp, nil
	}

	var params types.RevisionCherryPickParamsData
	if len(req.Params.Data) > 0 {
		if err := ecf.Decode(req.Params.Data, &params); err != nil {
			resp, _ := handler.NewErrorResponse(400, "invalid_params", "could not decode cherry-pick params")
			return resp, nil
		}
	}

	if params.Prefix == "" {
		resp, _ := handler.NewErrorResponse(400, "invalid_params", "prefix is required")
		return resp, nil
	}
	params.Prefix = resolvePrefix(params.Prefix, string(hctx.LocalPeerID))
	ph := PrefixHash(params.Prefix)

	if params.Version.IsZero() {
		resp, _ := handler.NewErrorResponse(400, "invalid_params", "version is required")
		return resp, nil
	}

	if resp := hctx.CheckCallerPath("cherry-pick", params.Prefix); resp != nil {
		return resp, nil
	}
	if resp := pfPickStrategy(params.Strategy); resp != nil {
		return resp, nil
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	// H-11 item 3: an apply left unfinished here completes first.
	if resp := h.completePendingApply(hctx, params.Prefix); resp != nil {
		return resp, nil
	}

	// Load the cherry-picked version.
	// A-67 §1/§3: admitted first, so the parent ladder below only ever
	// answers about a version whose history the principal may read.
	pickedVer, ok := loadVersion(hctx, params.Version)
	if !ok || !admitVersion(hctx, params.Prefix, ph, params.Version, nil) {
		resp, _ := handler.NewErrorResponse(404, "version_not_found", "version not found")
		return resp, nil
	}

	// Need current head.
	localHead, hasHead := hctx.LocationIndex.Get(headPath(ph))
	if !hasHead {
		resp, _ := handler.NewErrorResponse(400, "invalid_params", "no head version exists")
		return resp, nil
	}

	// Determine parent for three-way merge per REVISION v2.2 §4.4.15.
	if len(pickedVer.Parents) == 0 {
		resp, _ := handler.NewErrorResponse(400, "no_parent", "cannot cherry-pick an initial version")
		return resp, nil
	}

	var parentHash hash.Hash
	if !params.Parent.IsZero() {
		// Validate specified parent is in version's parent list.
		found := false
		for _, p := range pickedVer.Parents {
			if p == params.Parent {
				found = true
				break
			}
		}
		if !found {
			resp, _ := handler.NewErrorResponse(400, "invalid_parent", "specified parent is not in version's parent list")
			return resp, nil
		}
		parentHash = params.Parent
	} else if len(pickedVer.Parents) > 1 {
		resp, _ := handler.NewErrorResponse(400, "ambiguous_parent", "merge version has multiple parents — specify which parent to diff against")
		return resp, nil
	} else {
		parentHash = pickedVer.Parents[0]
	}

	var ancestorRoot hash.Hash
	if parentVer, ok := loadVersion(hctx, parentHash); ok {
		ancestorRoot = parentVer.Root
	}

	localVer, ok := loadVersion(hctx, localHead)
	if !ok {
		resp, _ := handler.NewErrorResponse(500, "internal_error", "failed to load local version")
		return resp, nil
	}

	// Per-file DRAFT 10 §18.3: one writing version or none, no record.
	var warnings []types.RevisionCascadeWarningData
	stale := func() *handler.Response { return staleCherryPick(params.Version) }
	v, undecided, conflicts, resp := h.pfPick(hctx, params.Prefix, "cherry-pick", ancestorRoot, pickedVer.Root, localHead, localVer.Root, params.Strategy, &warnings, stale)
	if resp != nil {
		return resp, nil
	}
	result := types.RevisionCherryPickResultData{Status: "cherry_picked", Version: v, Source: params.Version, CascadeWarnings: warnings}
	if undecided {
		result = types.RevisionCherryPickResultData{Status: "undecided", Source: params.Version, Conflicts: conflicts}
	}
	if undecided && mutPfPick321 { // §4.4.15 as a mutation: 3.21's word for what it could not apply
		result.Status, result.Version = "cherry_picked_with_conflicts", hash.Hash{}
	}
	resultEntity, _ := result.ToEntity()
	return &handler.Response{Status: 200, Result: resultEntity}, nil
}

// staleCherryPick is cherry-pick's answer when head moved before anything was
// applied: no version, since none was made, and source as the request named
// it (kept-version §3q.3). Until 2026-12-11 go sent a zero hash for both.
func staleCherryPick(source hash.Hash) *handler.Response {
	result := types.RevisionCherryPickResultData{Status: "stale_local_head_retry", Source: source}
	resultEntity, _ := result.ToEntity()
	return &handler.Response{Status: 200, Result: resultEntity}
}
