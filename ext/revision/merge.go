package revision

import (
	"context"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"
)

// handleMerge implements the merge operation per EXTENSION-REVISION v2.1 §4.4.4.
//
// The peer's own act may supply what it merges: the entities it carries in
// the operation (LocalExecuteRequest.Included) are SUPPLIED, keyed by the
// hash this peer computes (A-67 §1; core -L keys the carve-out on who
// supplied the hash, and here that is the peer). That is how a host merges a
// version it built from a direct read as a child of a version that is not
// the head (REPOS Am. 8 §13e.1) in one operation, never by checking out a
// branch a standing follow could merge into meanwhile. A caller's request
// supplies nothing: a merge has no source_envelope (A-67 §14.1).
func (h *Handler) handleMerge(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if hctx == nil || !hctx.PeerOwnAct() || len(hctx.Included) == 0 {
		return h.merge(ctx, req, nil)
	}
	if resp := checkContext(hctx); resp != nil {
		return resp, nil
	}
	sup := supplied{}
	for _, ent := range hctx.Included {
		if ent.Validate() != nil {
			continue
		}
		if _, err := hctx.Store.Put(ent); err != nil {
			resp, _ := handler.NewErrorResponse(500, "internal_error", "store a supplied entity: "+err.Error())
			return resp, nil
		}
		sup[ent.ContentHash] = struct{}{}
	}
	return h.merge(ctx, req, sup)
}

// merge is handleMerge with the hashes this operation was SUPPLIED (A-67 §1):
// a pull passes what it received from the remote in the same operation, so the
// version it just fetched is admitted as supplied; the peer's own act passes
// what it carried (handleMerge). The wire supplies nothing to a REVISION
// merge.
//
// authorizedAs is the operation the caller dispatched: "merge", or "pull" for
// a pull's merge step. EXTENSION-REVISION §4.3 asks a pull for the handler
// and the prefix, and §9.5 for put on each path it binds; it names no merge
// grant. Re-checking the step as "merge" made a pull-only grant pass against
// an empty or current remote and fail the first time there was anything to
// merge.
func (h *Handler) merge(ctx context.Context, req *handler.Request, sup supplied) (*handler.Response, error) {
	return h.mergeAs(ctx, req, sup, "merge")
}

func (h *Handler) mergeAs(ctx context.Context, req *handler.Request, sup supplied, authorizedAs string) (*handler.Response, error) {
	hctx := req.Context
	if resp := checkContext(hctx); resp != nil {
		return resp, nil
	}

	var params types.RevisionMergeParamsData
	if len(req.Params.Data) > 0 {
		if err := ecf.Decode(req.Params.Data, &params); err != nil {
			resp, _ := handler.NewErrorResponse(400, "invalid_params", "could not decode merge params")
			return resp, nil
		}
	}

	if params.Prefix == "" {
		resp, _ := handler.NewErrorResponse(400, "invalid_params", "prefix is required")
		return resp, nil
	}

	// H-7 (§3c.3 item 4): a per-call rule is validated when it is written,
	// which is now — before anything is ingested, merged or bound.
	if resp := (mergeOverride{strategy: params.Strategy, deletionResolution: params.DeletionResolution}).validate(); resp != nil {
		return resp, nil
	}

	// REVISION merge has no source_envelope (PROPOSAL-A-BINDING-ADMITS-ONLY-
	// WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ §14.1, the staging row's
	// sites [MUST]; §4.4.4 merge-params declares none). go accepted one,
	// declared in no params type, so one request got two answers across peers
	// under MUST-ignore; RevisionMergeParamsData no longer has the field, and
	// a merge that carries one is answered as one naming no version. The
	// bytes a pull received reach this merge as `sup`, never as a field.
	if params.RemoteVersion.IsZero() {
		resp, _ := handler.NewErrorResponse(400, "invalid_params", "remote_version is required")
		return resp, nil
	}

	params.Prefix = resolvePrefix(params.Prefix, string(hctx.LocalPeerID))
	ph := PrefixHash(params.Prefix)

	if resp := hctx.CheckCallerPath(authorizedAs, params.Prefix); resp != nil {
		return resp, nil
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	// H-11 item 3: an apply left unfinished here completes first.
	if resp := h.completePendingApply(hctx, params.Prefix); resp != nil {
		return resp, nil
	}

	// Get local head.
	localHead, _ := hctx.LocationIndex.Get(headPath(ph))

	// Validate remote version exists, and admit it (A-67 §1): supplied in
	// this operation, or in this prefix's history, which the principal may
	// read. An inadmissible version answers as one not held. A fast-forward
	// is a merge and is admitted the same way.
	remoteEntry, ok := loadVersion(hctx, params.RemoteVersion)
	if !ok || !admitVersion(hctx, params.Prefix, ph, params.RemoteVersion, sup) {
		resp, _ := handler.NewErrorResponse(404, "version_not_found", "remote version not found")
		return resp, nil
	}
	// A version admitted only because it was SUPPLIED admits no trie by
	// itself (core -L Amendment 3 items 2 and 5; A-67 §13.1, the push
	// receiver row): every node and leaf of its trie must have been supplied
	// in this operation or be readable locally. A node held here for someone
	// else and not supplied answers exactly as a node not held — the same
	// answer as a version not held. A version a reference reaches had its
	// trie admitted by the operation that wrote the reference.
	if _, carried := sup[params.RemoteVersion]; carried && !versionReachable(hctx, params.Prefix, ph, params.RemoteVersion) {
		admitted := admittedBy(sup, localReadable(hctx, params.Prefix, ph))
		if missing := collectMissingPullHashes(hctx.Store, remoteEntry.Root, admitted); len(missing) > 0 {
			resp, _ := handler.NewErrorResponse(404, "version_not_found", "remote version not found")
			return resp, nil
		}
	}

	if mutPfDryRun321 && params.DryRun != nil && *params.DryRun {
		// §4.4.4 as a mutation: a dry run answered without the merge's own
		// test (3.21's dry run checked no mark).
		e, _ := types.RevisionMergeResultData{Status: "would_merge"}.ToEntity()
		return &handler.Response{Status: 200, Result: e}, nil
	}
	return h.pfGoIn(ctx, hctx, params, localHead, params.RemoteVersion), nil
}
