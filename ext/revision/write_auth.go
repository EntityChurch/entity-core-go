package revision

import (
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// authorizeBindingWrites is EXTENSION-REVISION §9.5's caller-authorized
// write rule: every binding an operation writes under the caller's prefix is
// `put` on that path, under the caller's capability with the handler's serve
// bound as the ceiling (check_caller_path in the tree's frame). If any path
// is denied, the whole operation fails before its first write.
//
// Until this, go bound every path a merge, cherry-pick, revert or checkout
// computed under the handler's reach alone, after one check of the
// operation on the prefix: a caller with `merge` on a prefix wrote paths
// under it it held no `put` on.
//
// Reserved revision metadata is the handler's own write (§9.5's
// handler-authorized row) and is not checked here. The peer's own act (an
// unfinished apply completed at startup) has no caller and passes.
func authorizeBindingWrites(hctx *handler.HandlerContext, prefix, op string, rels []string) *handler.Response {
	for _, rel := range rels {
		p := prefix + rel
		if isReservedPath(p) {
			continue
		}
		if resp := hctx.CheckCallerPathIn("system/tree", "put", p); resp != nil {
			resp, _ = handler.NewErrorResponse(403, "capability_denied",
				op+": the caller's capability does not cover put on "+p+" (EXTENSION-REVISION §9.5)")
			return resp
		}
	}
	return nil
}

// authorizeTranscription runs authorizeBindingWrites over every path the
// transcription from version `from` to `target` binds or unbinds.
func authorizeTranscription(hctx *handler.HandlerContext, prefix, op string, from, target hash.Hash) *handler.Response {
	var fromRoot hash.Hash
	if !from.IsZero() {
		fv, ok := loadVersionFromStore(hctx.Store, from)
		if !ok {
			return nil // applyVersion reports it
		}
		fromRoot = fv.Root
	}
	tv, ok := loadVersionFromStore(hctx.Store, target)
	if !ok {
		return nil
	}
	steps, err := transcriptionDiff(hctx.Store, fromRoot, tv.Root)
	if err != nil {
		return nil // applyVersion reports the walk failure with its declarers
	}
	rels := make([]string, len(steps))
	for i, s := range steps {
		rels[i] = s.Path
	}
	return authorizeBindingWrites(hctx, prefix, op, rels)
}

// trieDiffPaths is every path a TrieDiff result binds, rebinds or unbinds.
func trieDiffPaths(added map[string]hash.Hash, removed map[string]hash.Hash, changed map[string]types.DiffChangeData) []string {
	out := make([]string, 0, len(added)+len(removed)+len(changed))
	for p := range added {
		out = append(out, p)
	}
	for p := range removed {
		out = append(out, p)
	}
	for p := range changed {
		out = append(out, p)
	}
	return out
}
