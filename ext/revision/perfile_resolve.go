package revision

import (
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// pfResolve is `resolve` under the per-file merge (DRAFT 9 §4: "`resolve`
// does one of these in one act"). The peer-local store is retired (§6.1), so
// the conflict is the record the live tree transcribes at
// {prefix}.conflicts/{path} (§11.2); none there answers 404 no_conflict.
// `resolved` is admitted only where it is bound at path or at a kept copy of
// the unit and the principal may `get` it there (A-67 §1's row, read over the
// unit). The act binds path to it (or unbinds path), and unbinds the record
// and the unit's kept copies: §4's accept or take-the-other. Nothing is
// minted here: the next version records it, its absent record being a write
// to path (§11.2) and its marker at .conflicts/{path} closing the conflict
// (§13.2). A copy a person edited is no longer the unit's (§11.3) and stands.
// The record's entity stays in the store: versions bind it.
//
// The reading is py's SA-PY-187, proposed to arch for §4.4.5's text.
func pfResolve(hctx *handler.HandlerContext, prefix, path string, resolved *hash.Hash) *handler.Response {
	recPath := prefix + conflictsDir + path
	recHash, bound := hctx.LocationIndex.Get(recPath)
	var rec FrontierConflict
	ok := false
	if bound {
		if ent, held := hctx.Store.Get(recHash); held {
			rec, ok = FrontierConflictFromEntity(ent)
		}
	}
	if !ok {
		resp, _ := handler.NewErrorResponse(404, "no_conflict", "no conflict at path: "+path)
		return resp
	}

	var copies []string
	for _, m := range rec.Frontier {
		if m.Entity.IsZero() || m.Entity == rec.Shown {
			continue
		}
		c := prefix + keepBothName(path, m.Entity)
		if h, ok := hctx.LocationIndex.Get(c); ok && (h == m.Entity || mutPfResolveEndsWrite) {
			copies = append(copies, c)
		}
	}

	if resolved != nil {
		admitted := false
		for _, p := range append([]string{prefix + path}, copies...) {
			if h, ok := hctx.LocationIndex.Get(p); ok && h == *resolved && principalMayGet(hctx, p) {
				admitted = true
				break
			}
		}
		if mutPfResolveAnyHeld {
			admitted = true // §18.1 as a mutation: any held entity, member of the unit or not
		}
		if !admitted || !hctx.Store.Has(*resolved) {
			resp, _ := handler.NewErrorResponse(404, "resolved_not_found", "resolved entity is not bound at the path or a kept copy of it")
			return resp
		}
		if cur, ok := hctx.LocationIndex.Get(prefix + path); !ok || cur != *resolved {
			if _, resp := bind(hctx, prefix+path, *resolved, "resolve"); resp != nil {
				return resp
			}
		}
	} else if _, ok := hctx.LocationIndex.Get(prefix + path); ok {
		if _, _, _, err := hctx.TreeRemove(prefix+path, "resolve"); err != nil {
			resp, _ := handler.NewErrorResponse(500, "storage_error", "resolve: unbind "+path+": "+err.Error())
			return resp
		}
	}
	for _, p := range append(copies, recPath) {
		if _, _, _, err := hctx.TreeRemove(p, "resolve"); err != nil {
			resp, _ := handler.NewErrorResponse(500, "storage_error", "resolve: unbind "+p+": "+err.Error())
			return resp
		}
	}

	result := types.RevisionResolveResultData{
		Path:               path,
		Resolved:           resolved,
		RemainingConflicts: uint64(hctx.LocationIndex.LenPrefix(prefix + conflictsDir)),
	}
	resultEntity, err := result.ToEntity()
	if err != nil {
		resp, _ := handler.NewErrorResponse(500, "internal_error", "failed to create result entity")
		return resp
	}
	return &handler.Response{Status: 200, Result: resultEntity}
}
