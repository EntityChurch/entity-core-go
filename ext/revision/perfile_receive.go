package revision

import (
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// receiveDerived is per-file DRAFT 5 §12.4 site 1: a receiver never fetches
// a derived version's tree, it computes it from its parents, which is
// §9.2's check made when the version is fetched instead of when it goes in.
// A derived version is reached by nothing at its remote once the remote goes
// in again (its parents are its cover, §10.4), so a fetch of its tree races
// the remote; a writing version stays reachable from every later head.
//
// It returns the entities the computation made (the trie nodes and records
// of the version's tree, held nowhere yet) and whether it computed: false,
// with no answer, where a parent or the history below one is not held
// (§10.3), the one case whose tree is fetched (§12.4's re-read). A version
// that does not recompute is 409 derived_mismatch, as at going in. A version
// that recomputes is marked checked in the prefix ph's location index as
// well as the process (checkMarks): the mark is a fact about the hash, so it
// holds even if this transfer later fails and persists nothing.
func (h *Handler) receiveDerived(hctx *handler.HandlerContext, ph string, v hash.Hash, e types.RevisionEntryData) (map[hash.Hash]entity.Entity, bool, *handler.Response) {
	sc := newScratchContent(hctx.Store)
	w := newPfWalk(sc, h.pfc())
	w.marks = &checkMarks{li: hctx.LocationIndex, ph: ph}
	for _, p := range e.Parents {
		if _, ok := w.entry(p); !ok {
			return nil, false, nil
		}
	}
	bad := w.checkOne(v, e)
	if w.err != nil {
		if _, ok := w.err.(*shallowHistoryError); ok {
			return nil, false, nil
		}
		return nil, false, walkFailure("fetch", w.err)
	}
	if bad != nil {
		return nil, false, derivedMismatchResponse(bad)
	}
	w.markChecked(v)
	return sc.held, true, nil
}

// derivedMismatchResponse is §9.2's refusal, and §12.3's: a part of a
// version that is computed does not recompute.
func derivedMismatchResponse(bad *derivedMismatch) *handler.Response {
	msg := "version " + bad.version.String() + " does not recompute"
	if bad.path != "" {
		msg += " at " + bad.path
	}
	resp, _ := handler.NewErrorResponse(409, "derived_mismatch", msg)
	return resp
}

// snapshotRefused reports whether resp is a remote's 404 snapshot_not_found
// to a fetch-entities round, relayed as 502 remote_refused.
func snapshotRefused(resp *handler.Response) bool {
	if resp == nil || resp.Status != 502 || resp.Result.Type != types.TypeError {
		return false
	}
	ed, err := types.ErrorDataFromEntity(resp.Result)
	return err == nil && ed.Code == "remote_refused" && ed.RemoteCode == "snapshot_not_found"
}
