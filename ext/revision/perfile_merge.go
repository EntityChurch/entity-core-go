package revision

import (
	"context"

	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// pfGoIn is going in under the per-file spike (DRAFT 2 §3, §9.2): check the
// remote's history, then fast-forward, or mint the sync merge of the cover.
// A per-call value makes it a merge a person asks for (§5, perfile_asked.go):
// the sync merge, then the caller's decisions at what it leaves open. A
// follow carries none and goes in by §3 only. A dry run computes the same
// answer into a scratch store and applies nothing (DRAFT 9 §16.1): one test
// for both words. The caller holds h.mu and has admitted remote.
func (h *Handler) pfGoIn(ctx context.Context, hctx *handler.HandlerContext, params types.RevisionMergeParamsData, localHead, remote hash.Hash) *handler.Response {
	ok200 := func(status string, version hash.Hash, open []string) *handler.Response {
		r := types.RevisionMergeResultData{Status: status, Version: version, Conflicts: open}
		ent, _ := r.ToEntity()
		return &handler.Response{Status: 200, Result: ent}
	}
	stale := func() *handler.Response { return ok200("stale_local_head_retry", hash.Hash{}, nil) }
	dry := params.DryRun != nil && *params.DryRun

	// §9.2: every derived version in the history going in is checked once.
	// The check computes into a scratch store: it keeps nothing.
	// A dry run checks with no shared cache and writes no mark: a version it
	// found sound is checked again, and marked, by the merge that writes.
	chkCache := h.pfc()
	if dry {
		chkCache = nil
	}
	chk := newPfWalk(newScratchContent(hctx.Store), chkCache)
	marks := &checkMarks{li: hctx.LocationIndex, ph: PrefixHash(params.Prefix), readOnly: dry}
	chk.marks = marks
	if resp := chk.checkGoingIn(remote, "merge"); resp != nil {
		return resp
	}

	var warnings []types.RevisionCascadeWarningData
	if localHead.IsZero() {
		if dry {
			return ok200("fast_forward", remote, nil)
		}
		if resp := h.transcribe(hctx, params.Prefix, "merge", hash.Hash{}, remote, &warnings, stale); resp != nil {
			return resp
		}
		return ok200("fast_forward", remote, nil)
	}
	rel, shallow := checkRelationship(hctx.Store, localHead, remote)
	if !shallow.IsZero() {
		return shallowHistory("merge", shallow)
	}
	if mutPfAskedFirst && pfCallOf(params).asked() && (rel == relInSync || rel == relAhead) {
		rel = relDiverged // §18.2 as a mutation: the asked merge read before the relationship
	}
	if mutNothingInRecords && !dry && (rel == relInSync || rel == relAhead) {
		// §2.2 as a mutation (4.1, REV-NOTHING-COMING-IN-WRITES-NOTHING): the
		// record steps run before the early return.
		if lv, ok := loadVersion(hctx, localHead); ok {
			pfRecords(hctxWriter(hctx, "merge", &warnings), params.Prefix, lv.Root, lv.Root, nil)
		}
	}
	switch rel {
	case relInSync:
		return ok200("already_in_sync", hash.Hash{}, nil)
	case relAhead:
		return ok200("already_ahead", hash.Hash{}, nil)
	case relBehind:
		if pfCallOf(params).asked() && !mutPfAskedTwoOnly {
			break // §5: the caller decides what the fast-forward leaves open, below
		}
		if dry {
			return ok200("fast_forward", remote, nil)
		}
		if resp := h.transcribe(hctx, params.Prefix, "merge", localHead, remote, &warnings, stale); resp != nil {
			return resp
		}
		return ok200("fast_forward", remote, nil)
	}

	// A dry run keeps nothing: no store, and no cache that would name what
	// it computed by hash (§16.3).
	var cs store.ContentStore = hctx.Store
	w := newPfWalk(cs, h.pfc())
	w.marks = marks
	if dry {
		cs = newScratchContent(hctx.Store)
		w = newPfWalk(cs, nil)
	}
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
		if target, err = cs.Put(ent); err != nil {
			resp, _ := handler.NewErrorResponse(500, "internal_error", "store the derived version")
			return resp
		}
		w.markChecked(target) // a peer's own derived version is checked by being minted
	}
	// §5: a merge a person asks for decides, in one writing version on the
	// cover, what the sync merge left open and the call's values decide.
	call := pfCallOf(params)
	if call.asked() && (len(m.cover) > 1 || !mutPfAskedTwoOnly) && len(m.open) > 0 && !mutPfAskedIgnored {
		v, open := w.askedMerge(m, localHead, remote, call)
		if w.err != nil {
			return walkFailure("merge", w.err)
		}
		if !v.IsZero() {
			target, m.open = v, open
		}
	}
	// §9.3: what this peer's own configuration resolves of what the sync
	// merge left open is its own write, on top, in this same going-in —
	// only where the call carries no per-call value. 4.2 §4.4.4: `if asked
	// is not empty: asked_decisions … elif len(N) > 1: own_resolution`. A
	// call whose values decide nothing answers the sync merge's state; it
	// never falls through to the peer's configuration (before: a call
	// carrying `manual` was resolved by the peer's own three-way).
	if !call.asked() && len(m.cover) > 1 && len(m.open) > 0 {
		own := pfOwnConfig{
			entries: func(p string, typeNames []string) []ownEntry {
				return peerMergeEntries(hctx, p, typeNames)
			},
			deletion: func(p string) (string, bool) {
				d, ok := peerDeletionConfig(hctx, p)
				return string(d), ok
			},
			resolve: func(_, handlerPath string, base, l, r hash.Hash) (hash.Hash, ownAnswer) {
				switch res := dispatchMergeHandler(ctx, hctx, handlerPath, base, l, r); {
				case res.resolved:
					return res.hash, ownDecides
				case res.none:
					return hash.Hash{}, ownNext
				}
				return hash.Hash{}, ownEnds // §23.7: not served, or no answer it can use
			},
		}
		if v, ok := w.ownResolutions(target, m.open, own); ok {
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
	said := m.said(m.open)
	// The word is fast_forward exactly where 4.2's pseudocode takes that arm:
	// the local head is behind and the merge lands on the remote's own
	// version. The cover's size is not that test: a remote that is a sync
	// merge covers two writing versions, and a strictly-behind call that
	// carried any per-call value answered merged (workbench G-21d-1).
	ff := rel == relBehind && target == remote
	if dry {
		if ff {
			return ok200("fast_forward", target, nil)
		}
		if len(said) > 0 {
			return ok200("would_conflict", hash.Hash{}, said)
		}
		return ok200("would_merge", hash.Hash{}, nil)
	}
	if resp := h.transcribe(hctx, params.Prefix, "merge", localHead, target, &warnings, stale); resp != nil {
		return resp
	}
	if ff {
		return ok200("fast_forward", target, nil)
	}
	// The word counts what this merge computes (4.2 §3.6 step 4, folded from
	// DRAFT 9 §16.1); an inherited
	// conflict stays in .conflicts/ and is not named here.
	status := "merged"
	if len(said) > 0 {
		status = "merged_with_conflicts"
	}
	return ok200(status, target, said)
}
