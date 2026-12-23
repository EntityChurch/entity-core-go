package revision

import (
	"context"

	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// H-10, replaced (EXTENSION-REVISION 3.17, PROPOSAL-A-KEPT-VERSION-KEEPS-
// EVERY-BYTE-IT-NAMES-AND-A-CONFIG-DELETE-NAMES-ITS-PREFIX §3f.2 [MUST];
// check REV-FF-RECORDS-OWN-CONFLICT): a peer that fast-forwards over a merge
// version naming the peer's own previous head as a parent classifies that
// merge's paths three-way under its own merge configuration, and records a
// conflict (§2.2) at each path it classifies as conflicted, with caller_side
// naming its own previous head's side (H-9). It changes no binding and mints
// no version. When a later fast-forward rebinds a path holding a conflict,
// by a version that is not a merge leaving that path conflicted, the
// conflict is settled by that version and removed.
//
// "A conflict", whoever recorded it (§3g.3; arch -22-a G-21b-7 ②): a
// fast-forward descends from the head that recorded it, so its version was
// made by someone who held that head and chose a value. go's settlement has
// always read every conflict at a rebound path (recordFollowerConflicts);
// TestRevFFSettlesAnyConflictAtARebindPath pins it for one the peer's own
// three-way merge recorded.
//
// The trigger is the fast-forward's tip only (§3g.3 ①): a merge of the peer's own head
// deeper in the span than the tip is left to the builds by §3f.2, and go
// does not classify it.

// ffClassification is what a fast-forward learned about its tip before
// applying it: the conflicts to record as the peer's own, and the paths the
// tip leaves conflicted (which it therefore does not settle).
type ffClassification struct {
	own      []types.RevisionConflictData
	leftOpen map[string]bool
	// unknown is set when the tip is a merge this peer could not classify
	// (not its own head's merge, and a parent or trie is not readable): no
	// conflict is settled then, since leaving one is safe and settling one
	// the tip left open loses the follower's only signal.
	unknown bool
}

// classifyFastForward classifies the tip of a fast-forward from localHead.
// A merge naming localHead as a parent is classified as the peer's own
// (§3f.2's first rule): a parent or trie it cannot read refuses (EXTENSION-
// TREE §3.8 R1), before anything is applied. Any other two-parent tip is
// classified only to learn which paths it leaves conflicted, best-effort.
func (h *Handler) classifyFastForward(ctx context.Context, hctx *handler.HandlerContext, params types.RevisionMergeParamsData, localHead, tip hash.Hash, tipEntry types.RevisionEntryData) (ffClassification, *handler.Response) {
	var out ffClassification
	if len(tipEntry.Parents) != 2 {
		return out, nil
	}
	mine, theirs := tipEntry.Parents[0], tipEntry.Parents[1]
	isOwn := false
	switch {
	case localHead.IsZero():
	case localHead == mine:
		isOwn = true
	case localHead == theirs:
		isOwn = true
		mine, theirs = theirs, mine
	}
	if !isOwn && len(hctx.LocationIndex.List(conflictListPrefix(PrefixHash(params.Prefix)))) == 0 {
		// Nothing recorded here for the tip to leave open or settle.
		return out, nil
	}
	conflicts, err := classifyMerge(ctx, hctx, params, mine, theirs, tip)
	if err != nil {
		if isOwn {
			if se, ok := err.(*shallowHistoryError); ok {
				return out, shallowHistory("merge", se.version)
			}
			return out, walkFailure("merge", err)
		}
		out.unknown = true
		return out, nil
	}
	out.leftOpen = make(map[string]bool, len(conflicts))
	for _, c := range conflicts {
		out.leftOpen[c.Path] = true
	}
	if isOwn {
		out.own = conflicts
	}
	return out, nil
}

// classifyMerge is the three-way classification of a merge of mine and
// theirs under this peer's own rule for the prefix — its merge
// configuration, under this call's per-call rule when one was given (H-7) —
// ordered as performMerge orders it, with caller_side naming mine's side.
func classifyMerge(ctx context.Context, hctx *handler.HandlerContext, params types.RevisionMergeParamsData, mine, theirs, declaredBy hash.Hash) ([]types.RevisionConflictData, error) {
	mineVer, ok := loadVersion(hctx, mine)
	if !ok {
		return nil, &tree.IncompleteWalkError{Missing: mine, DeclaredBy: declaredBy}
	}
	theirVer, ok := loadVersion(hctx, theirs)
	if !ok {
		return nil, &tree.IncompleteWalkError{Missing: theirs, DeclaredBy: declaredBy}
	}
	var base types.RevisionEntryData
	ba := mergeBase(hctx.Store, mine, theirs)
	if !ba.shallow.IsZero() {
		return nil, &shallowHistoryError{version: ba.shallow}
	}
	if ancestor := ba.base; !ancestor.IsZero() {
		if base, ok = loadVersion(hctx, ancestor); !ok {
			return nil, &tree.IncompleteWalkError{Missing: ancestor, DeclaredBy: declaredBy}
		}
	} else {
		emptyRoot, err := tree.BuildTrie(hctx.Store, nil)
		if err != nil {
			return nil, err
		}
		base = types.RevisionEntryData{Root: emptyRoot}
	}

	ph := PrefixHash(params.Prefix)
	cfg, hasCfg := loadConfig(hctx, ph)
	mergeOrder := "deterministic"
	if hasCfg && cfg.MergeOrder != "" {
		mergeOrder = cfg.MergeOrder
	}
	orderedLocal, orderedRemote := mine, theirs
	localRoot, remoteRoot := mineVer.Root, theirVer.Root
	if mergeOrder == "deterministic" {
		orderedLocal, orderedRemote = normalizeMergeSides(mine, theirs)
		if orderedLocal != mine {
			localRoot, remoteRoot = theirVer.Root, mineVer.Root
		}
	}
	// Only the conflicts are wanted: what a resolved path would store is
	// held in scratch and dropped (FOLLOWING DRAFT 2 §11.1 item 4).
	// The rule the merge applied: the same base's rule record (R-4).
	override, err := overrideFor(hctx.Store, params, ba.base, base.Root,
		map[hash.Hash]hash.Hash{mine: mineVer.Root, theirs: theirVer.Root})
	if err != nil {
		return nil, err
	}
	_, _, conflicts, err := trieMergeBindings(
		ctx, newScratchContent(hctx.Store), hctx, params.Prefix,
		override,
		base.Root, localRoot, remoteRoot, orderedLocal, orderedRemote,
	)
	if err != nil {
		if iw, ok := tree.AsIncompleteWalk(err); ok {
			err = iw.WithDeclarer(base.Root, declaredBy)
		}
		return nil, err
	}
	callerSide := types.ConflictSideLocal
	if orderedLocal != mine {
		callerSide = types.ConflictSideRemote
	}
	stampCallerSide(conflicts, callerSide)
	return conflicts, nil
}

// recordFollowerConflicts writes §3f.2's two effects after the fast-forward
// applied: each conflict classified as the peer's own is recorded
// (superseding one already there), and a conflict at a path the fast-forward
// rebound, and that its tip does not leave conflicted, is settled by it and
// removed. Conflicts are peer-local (§2.2): system/revision/{H}/conflicts/,
// never in a version.
func recordFollowerConflicts(hctx *handler.HandlerContext, ph string, cl ffClassification, rebound []transcriptionStep, warnings *[]types.RevisionCascadeWarningData) *handler.Response {
	for _, c := range cl.own {
		cPath := conflictPath(ph, c.Path)
		if existing, ok := hctx.LocationIndex.Get(cPath); ok {
			c.Supersedes = existing
		}
		ent, err := c.ToEntity()
		if err != nil {
			resp, _ := handler.NewErrorResponse(500, "internal_error", "encode conflict: "+err.Error())
			return resp
		}
		if _, err := hctx.Store.Put(ent); err != nil {
			resp, _ := handler.NewErrorResponse(500, "storage_error", "store conflict: "+err.Error())
			return resp
		}
		cr, resp := bind(hctx, cPath, ent.ContentHash, "merge")
		if resp != nil {
			return resp
		}
		collectCascadeWarning(cr, cPath, warnings)
	}
	if cl.unknown {
		return nil
	}
	for _, s := range rebound {
		if cl.leftOpen[s.Path] {
			continue
		}
		cPath := conflictPath(ph, s.Path)
		if _, ok := hctx.LocationIndex.Get(cPath); !ok {
			continue
		}
		_, _, cr, err := hctx.TreeRemove(cPath, "merge")
		if err != nil {
			resp, _ := handler.NewErrorResponse(500, "storage_error", "settle conflict "+cPath+": "+err.Error())
			return resp
		}
		collectCascadeWarning(cr, cPath, warnings)
	}
	return nil
}
