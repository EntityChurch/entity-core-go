package revision

import (
	"context"

	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// pfGoIn is going in under the per-file spike (DRAFT 2 §3, §9.2): check the
// remote's history, then fast-forward, or mint the sync merge of the cover.
// A per-call strategy is not read: a follow goes in by §3 only (§5), and a
// merge a person asks for (P-4) is not part of the spike. The caller holds
// h.mu and has admitted remote.
func (h *Handler) pfGoIn(ctx context.Context, hctx *handler.HandlerContext, params types.RevisionMergeParamsData, localHead, remote hash.Hash) *handler.Response {
	ok200 := func(status string, version hash.Hash, open []string) *handler.Response {
		r := types.RevisionMergeResultData{Status: status, Version: version, Conflicts: open}
		ent, _ := r.ToEntity()
		return &handler.Response{Status: 200, Result: ent}
	}
	stale := func() *handler.Response { return ok200("stale_local_head_retry", hash.Hash{}, nil) }

	// §9.2: every derived version in the history going in is checked once.
	// The check computes into a scratch store: it keeps nothing.
	chk := newPfWalk(newScratchContent(hctx.Store), h.pfc())
	if bad := chk.checkHistory(remote); bad != nil {
		return derivedMismatchResponse(bad)
	}

	var warnings []types.RevisionCascadeWarningData
	if localHead.IsZero() {
		if resp := h.transcribe(hctx, params.Prefix, "merge", hash.Hash{}, remote, &warnings, stale); resp != nil {
			return resp
		}
		return ok200("fast_forward", remote, nil)
	}
	rel, shallow := checkRelationship(hctx.Store, localHead, remote)
	if !shallow.IsZero() {
		return shallowHistory("merge", shallow)
	}
	switch rel {
	case relInSync:
		return ok200("already_in_sync", hash.Hash{}, nil)
	case relAhead:
		return ok200("already_ahead", hash.Hash{}, nil)
	case relBehind:
		if resp := h.transcribe(hctx, params.Prefix, "merge", localHead, remote, &warnings, stale); resp != nil {
			return resp
		}
		return ok200("fast_forward", remote, nil)
	}

	w := newPfWalk(hctx.Store, h.pfc())
	m := w.syncMerge([]hash.Hash{localHead, remote})
	if se, ok := w.err.(*shallowHistoryError); ok {
		return shallowHistory("merge", se.version)
	}
	if w.err != nil {
		return walkFailure("merge", w.err)
	}
	target := hash.Hash{}
	switch len(m.cover) {
	case 0:
		resp, _ := handler.NewErrorResponse(500, "internal_error", "a sync merge with no cover")
		return resp
	case 1:
		target = m.cover[0]
	default:
		ver := types.RevisionEntryData{Root: m.root, Parents: tree.SortedParents(m.cover), Derived: true}
		ent, err := ver.ToEntity()
		if err != nil {
			resp, _ := handler.NewErrorResponse(500, "internal_error", "build the derived version")
			return resp
		}
		if target, err = hctx.Store.Put(ent); err != nil {
			resp, _ := handler.NewErrorResponse(500, "internal_error", "store the derived version")
			return resp
		}
		w.markChecked(target) // a peer's own derived version is checked by being minted
	}
	// §9.3: what this peer's own configuration resolves of what the sync
	// merge left open is its own write, on top, in this same going-in.
	if len(m.cover) > 1 && len(m.open) > 0 {
		resolve := func(p string, base, l, r hash.Hash) (hash.Hash, bool) {
			choice := findMergeStrategy(hctx, params.Prefix, p, "", l, r)
			if choice.strategy != strategyHandler {
				return hash.Hash{}, false
			}
			res := dispatchMergeHandler(ctx, hctx, choice.handlerPath, base, l, r)
			return res.hash, res.resolved
		}
		if v, ok := w.ownResolutions(target, m.open, resolve); ok {
			target = v
			m.open = nil
			if rec, err := w.openAt(v); err == nil {
				m.open = rec
			}
		}
	}
	if target == localHead {
		return ok200("already_ahead", hash.Hash{}, nil)
	}
	if resp := h.transcribe(hctx, params.Prefix, "merge", localHead, target, &warnings, stale); resp != nil {
		return resp
	}
	status := "merged"
	if len(m.open) > 0 {
		status = "merged_with_conflicts"
	}
	return ok200(status, target, m.open)
}
