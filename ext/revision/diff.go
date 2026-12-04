package revision

import (
	"context"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// handleDiff implements the diff operation per EXTENSION-REVISION v2.1 §4.4.5.
// Computes the diff between two versions using their trie roots.
func (h *Handler) handleDiff(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if resp := checkContext(hctx); resp != nil {
		return resp, nil
	}

	var params types.RevisionDiffParamsData
	if len(req.Params.Data) > 0 {
		if err := ecf.Decode(req.Params.Data, &params); err != nil {
			resp, _ := handler.NewErrorResponse(400, "invalid_params", "could not decode diff params")
			return resp, nil
		}
	}

	if params.Prefix == "" {
		resp, _ := handler.NewErrorResponse(400, "invalid_params", "prefix is required")
		return resp, nil
	}
	if params.Base.IsZero() || params.Target.IsZero() {
		resp, _ := handler.NewErrorResponse(400, "invalid_params", "base and target are required")
		return resp, nil
	}

	params.Prefix = resolvePrefix(params.Prefix, string(hctx.LocalPeerID))
	ph := PrefixHash(params.Prefix)

	if resp := hctx.CheckCallerPath("diff", params.Prefix); resp != nil {
		return resp, nil
	}
	if resp := historyRefusal(hctx, params.Prefix, "diff"); resp != nil {
		return resp, nil
	}

	// Load both versions.
	// A-67 §3: each version named is admitted, or answered as not held.
	verA, ok := loadVersion(hctx, params.Base)
	if !ok || !admitVersion(hctx, params.Prefix, ph, params.Base, nil) {
		resp, _ := handler.NewErrorResponse(404, "version_not_found", "base version not found")
		return resp, nil
	}
	verB, ok := loadVersion(hctx, params.Target)
	if !ok || !admitVersion(hctx, params.Prefix, ph, params.Target, nil) {
		resp, _ := handler.NewErrorResponse(404, "version_not_found", "target version not found")
		return resp, nil
	}

	// Recursive trie diff — skips unchanged subtrees via hash comparison.
	added, removed, changed, unchanged, werr := tree.TrieDiff(hctx.Store, verA.Root, verB.Root)
	if werr != nil {
		// EXTENSION-TREE §3.8 R1: 502 incomplete_walk, never a shorter diff.
		if iw, ok := tree.AsIncompleteWalk(werr); ok {
			werr = iw.WithDeclarer(verA.Root, params.Base).WithDeclarer(verB.Root, params.Target)
		}
		return walkFailure("diff", werr), nil
	}

	// A-67 §15.3 (-L Amendment 3 item 6): within an admitted history diff
	// answers per path. A path the principal may not `get` does not appear
	// in added, removed or changed, and is not counted as unchanged. An
	// emptied readable set is answered 200 with what it may read: there is
	// no withheld count (§15.8).
	if rd := newPathReader(hctx, params.Prefix); !rd.all {
		targetBindings, werr := trieToBindings(hctx.Store, verB.Root)
		if werr != nil {
			if iw, ok := tree.AsIncompleteWalk(werr); ok {
				werr = iw.WithDeclarer(verB.Root, params.Target)
			}
			return walkFailure("diff", werr), nil
		}
		unchanged = 0
		for k := range targetBindings {
			_, isAdded := added[k]
			_, isChanged := changed[k]
			if !isAdded && !isChanged && rd.mayRead(k) {
				unchanged++
			}
		}
		for k := range added {
			if !rd.mayRead(k) {
				delete(added, k)
			}
		}
		for k := range removed {
			if !rd.mayRead(k) {
				delete(removed, k)
			}
		}
		for k := range changed {
			if !rd.mayRead(k) {
				delete(changed, k)
			}
		}
	}

	diff := types.DiffData{
		Base:      verA.Root,
		Target:    verB.Root,
		Added:     added,
		Removed:   removed,
		Changed:   changed,
		Unchanged: unchanged,
	}

	resultEntity, err := diff.ToEntity()
	if err != nil {
		resp, _ := handler.NewErrorResponse(500, "internal_error", "failed to create diff entity")
		return resp, nil
	}

	return &handler.Response{
		Status: 200,
		Result: resultEntity,
	}, nil
}
