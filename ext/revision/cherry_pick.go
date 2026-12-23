package revision

import (
	"context"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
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
	if perFile {
		if resp := pfPickStrategy(params.Strategy); resp != nil {
			return resp, nil
		}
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
	if perFile && !mutPfPick321 {
		var warnings []types.RevisionCascadeWarningData
		stale := func() *handler.Response { return staleCherryPick(params.Version) }
		v, undecided, resp := h.pfPick(hctx, params.Prefix, "cherry-pick", ancestorRoot, pickedVer.Root, localHead, localVer.Root, params.Strategy, &warnings, stale)
		if resp != nil {
			return resp, nil
		}
		result := types.RevisionCherryPickResultData{Status: "cherry_picked", Version: v, Source: params.Version, CascadeWarnings: warnings}
		if len(undecided) > 0 {
			result = types.RevisionCherryPickResultData{Status: "undecided", Source: params.Version, Conflicts: undecided}
		}
		resultEntity, _ := result.ToEntity()
		return &handler.Response{Status: 200, Result: resultEntity}, nil
	}

	// Recursive three-way merge.
	mergedBindings, deletions, conflicts, werr := trieMergeBindings(
		ctx,
		hctx.Store, hctx, params.Prefix, mergeOverride{},
		ancestorRoot, localVer.Root, pickedVer.Root,
		localHead, params.Version,
	)
	if werr != nil {
		// EXTENSION-TREE §3.8 R1: no merge of the half that resolved.
		if iw, ok := tree.AsIncompleteWalk(werr); ok {
			werr = iw.WithDeclarer(ancestorRoot, parentHash)
		}
		return walkFailure("cherry-pick", werr), nil
	}
	// H-9: the local side is this peer's head, never reordered.
	stampCallerSide(conflicts, localHead)

	// Build the version's trie from the merged state.
	projectedBindings := make([]tree.Binding, 0, len(mergedBindings))
	for relPath, h := range mergedBindings {
		projectedBindings = append(projectedBindings, tree.Binding{Path: relPath, Hash: h})
	}
	trieRoot, err := tree.BuildTrie(hctx.Store, projectedBindings)
	if err != nil {
		resp, _ := handler.NewErrorResponse(500, "internal_error", "failed to build cherry-pick trie")
		return resp, nil
	}

	// Create version with single parent (current head).
	cpVersion := types.RevisionEntryData{
		Root:    trieRoot,
		Parents: tree.SortedParents([]hash.Hash{localHead}),
	}
	versionEntity, _ := cpVersion.ToEntity()
	versionHash, _ := hctx.Store.Put(versionEntity)

	var cascadeWarnings []types.RevisionCascadeWarningData

	// One act, one version (H-11): under the prefix's serialization, check
	// head is still localHead, record the apply, write the bindings that move
	// the tree from localHead's trie to this version's (markers as unbinds,
	// auto-version suppressed for this prefix), and only then advance head
	// and the active branch, once. A head that moved answers
	// stale_local_head_retry before anything is applied.
	stale := func() *handler.Response { return staleCherryPick(params.Version) }
	if resp := h.transcribe(hctx, params.Prefix, "cherry-pick", localHead, versionHash, &cascadeWarnings, stale); resp != nil {
		return resp, nil
	}
	_ = deletions // trieMergeBindings binds a deletion as a marker; the diff carries it
	var cr *store.CascadeResult
	var resp *handler.Response

	// Store conflicts.
	for _, conflict := range conflicts {
		conflictEntity, err := conflict.ToEntity()
		if err != nil {
			continue
		}
		conflictHash, err := hctx.Store.Put(conflictEntity)
		if err != nil {
			continue
		}
		cPath := conflictPath(ph, conflict.Path)
		cr, resp = bind(hctx, cPath, conflictHash, "cherry-pick")
		if resp != nil {
			return resp, nil
		}
		collectCascadeWarning(cr, cPath, &cascadeWarnings)
	}

	status := "cherry_picked"
	if len(conflicts) > 0 {
		status = "cherry_picked_with_conflicts"
	}
	var conflictPaths []string
	for _, c := range conflicts {
		conflictPaths = append(conflictPaths, c.Path)
	}

	result := types.RevisionCherryPickResultData{
		Status:          status,
		Version:         versionHash,
		Source:          params.Version,
		Conflicts:       conflictPaths,
		CascadeWarnings: cascadeWarnings,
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
