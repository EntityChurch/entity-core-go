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
	localHead, hasLocalHead := hctx.LocationIndex.Get(headPath(ph))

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

	if perFile && (params.DryRun == nil || !*params.DryRun || !mutPfDryRun321) { // the per-file spike (perfile.go), its dry run too (DRAFT 9 §16.1); false in every build without its tag
		return h.pfGoIn(ctx, hctx, params, localHead, params.RemoteVersion), nil
	}

	if !hasLocalHead {
		return h.fastForward(ctx, hctx, params, hash.Hash{}, params.RemoteVersion)
	}

	// FOLLOWING Am. 4 §14.1, Am. 6 §16.2: a relationship the walk could not
	// establish across a boundary only one walk reached is no answer, and the
	// merge does not act on it.
	relationship, shallow := checkRelationship(hctx.Store, localHead, params.RemoteVersion)
	if !shallow.IsZero() {
		return shallowHistory("merge", shallow), nil
	}

	switch relationship {
	case "in_sync":
		result := types.RevisionMergeResultData{Status: "already_in_sync"}
		resultEntity, _ := result.ToEntity()
		return &handler.Response{Status: 200, Result: resultEntity}, nil

	case "ahead":
		result := types.RevisionMergeResultData{Status: "already_ahead"}
		resultEntity, _ := result.ToEntity()
		return &handler.Response{Status: 200, Result: resultEntity}, nil

	case "behind":
		return h.fastForward(ctx, hctx, params, localHead, params.RemoteVersion)

	case "diverged":
		return h.performMerge(ctx, hctx, params, localHead, params.RemoteVersion)

	default:
		resp, _ := handler.NewErrorResponse(500, "internal_error", "unexpected relationship: "+relationship)
		return resp, nil
	}
}

// fastForward applies a fast-forward merge.
//
// localHead is the prior committed head (zero when there is no prior head —
// first-ever sync). It is passed explicitly rather than re-read here so the
// data flow is visible at the call site, matching performMerge's signature.
func (h *Handler) fastForward(ctx context.Context, hctx *handler.HandlerContext, params types.RevisionMergeParamsData, localHead, remoteVersion hash.Hash) (*handler.Response, error) {
	remoteEntry, ok := loadVersion(hctx, remoteVersion)
	if !ok {
		resp, _ := handler.NewErrorResponse(500, "internal_error", "failed to load remote version")
		return resp, nil
	}

	var cascadeWarnings []types.RevisionCascadeWarningData

	dryRun := params.DryRun != nil && *params.DryRun
	if !dryRun {
		// REV-FF-RECORDS-OWN-CONFLICT: classified before anything is
		// applied, so a classification that cannot read a trie refuses with
		// nothing written.
		cl, resp := h.classifyFastForward(ctx, hctx, params, localHead, remoteVersion, remoteEntry)
		if resp != nil {
			return resp, nil
		}
		var fromRoot hash.Hash
		if !localHead.IsZero() {
			if lv, ok := loadVersion(hctx, localHead); ok {
				fromRoot = lv.Root
			}
		}
		rebound, err := transcriptionDiff(hctx.Store, fromRoot, remoteEntry.Root)
		if err != nil {
			return walkFailure("merge", err), nil
		}

		// One act, one version (H-11): apply the diff between the COMMITTED
		// LOCAL HEAD's trie and the remote version's trie — never the live
		// tree (A.3 version-transcription invariant: live paths neither trie
		// binds are in-flight writes and are preserved; a path only the local
		// trie binds is preserved too, since absence is not deletion and a
		// remote deletion is a marker, applied as an unbind) — and only then
		// advance head, once, to the remote version. With no prior head the
		// local trie is the empty trie. A head that moved since the merge read
		// it answers stale_local_head_retry before anything is applied.
		stale := func() *handler.Response {
			result := types.RevisionMergeResultData{Status: "stale_local_head_retry"}
			resultEntity, _ := result.ToEntity()
			return &handler.Response{Status: 200, Result: resultEntity}
		}
		if resp := h.transcribe(hctx, params.Prefix, "merge", localHead, remoteVersion, &cascadeWarnings, stale); resp != nil {
			return resp, nil
		}
		if resp := recordFollowerConflicts(hctx, PrefixHash(params.Prefix), cl, rebound, &cascadeWarnings); resp != nil {
			return resp, nil
		}
	}

	result := types.RevisionMergeResultData{
		Status:          "fast_forward",
		Version:         remoteVersion,
		CascadeWarnings: cascadeWarnings,
	}
	resultEntity, _ := result.ToEntity()
	return &handler.Response{Status: 200, Result: resultEntity}, nil
}

// performMerge does a full three-way merge for diverged branches.
func (h *Handler) performMerge(ctx context.Context, hctx *handler.HandlerContext, params types.RevisionMergeParamsData, localHead, remoteVersion hash.Hash) (*handler.Response, error) {
	ph := PrefixHash(params.Prefix)

	// FOLLOWING Am. 10 §21.3: two diverged heads with one root go in by the
	// one version named by the content versions under them, never a
	// cross-link of the two heads themselves (the merge storm, B-568) and
	// never max(local, remote) (a dropped lineage).
	if lv, ok := loadVersion(hctx, localHead); ok {
		if rv, ok := loadVersion(hctx, remoteVersion); ok && lv.Root == rv.Root {
			return h.mergeSameRoot(ctx, hctx, params, lv.Root, localHead, remoteVersion)
		}
	}

	dryRun := params.DryRun != nil && *params.DryRun

	// A dry run stores no merged entity (FOLLOWING DRAFT 2 §11.1 item 4).
	var mergeCS store.ContentStore = hctx.Store
	if dryRun {
		mergeCS = newScratchContent(hctx.Store)
	}
	out, err := mergeOf(ctx, mergeCS, hctx, params, localHead, remoteVersion)
	if se, ok := err.(*shallowHistoryError); ok {
		return shallowHistory("merge", se.version), nil
	}
	if err != nil {
		return walkFailure("merge", err), nil
	}
	mergedBindings, deletions, conflicts := out.merged, out.deletions, out.conflicts

	var cascadeWarnings []types.RevisionCascadeWarningData

	if !dryRun {
		// Build V_merge's trie from the merged state: mergedBindings already
		// represents the full resulting versioned state, and the apply below
		// is the diff from the local head's trie to it.
		projectedBindings := make([]tree.Binding, 0, len(mergedBindings))
		for relPath, h := range mergedBindings {
			projectedBindings = append(projectedBindings, tree.Binding{Path: relPath, Hash: h})
		}
		mergeTrieRoot, err := tree.BuildTrie(hctx.Store, projectedBindings)
		if err != nil {
			resp, _ := handler.NewErrorResponse(500, "internal_error", "failed to build merge trie")
			return resp, nil
		}

		// No oscillation check (REVISION Am. 8, R18-6): the candidate names
		// localHead as a parent, so no ancestor of localHead can be it. Two
		// heads with DIFFERENT roots whose result reaches an existing root are
		// committed as {root, sorted[local, remote]} (FOLLOWING Am. 10 §21.3's
		// restated invariant (3)): its parents' roots differ, so it is a
		// content version. Two heads with one root never reach here.
		// Create merge version with sorted parents.
		mergeVersion := types.RevisionEntryData{
			Root:    mergeTrieRoot,
			Parents: tree.SortedParents([]hash.Hash{localHead, remoteVersion}),
		}
		if mutOneParent { // the scenario set's known-bad K4 (mut_oneparent.go); false in every build without the tag
			mergeVersion.Parents = []hash.Hash{localHead}
		}
		versionEntity, _ := mergeVersion.ToEntity()
		versionHash, _ := hctx.Store.Put(versionEntity)

		// One act, one version (H-11). Under the prefix's serialization (h.mu
		// and the auto-versioner's per-prefix lock, held from the head check
		// through the head advance — the F10 part-7 phantom-marker window):
		// re-check head is still localHead (a head that moved answers
		// stale_local_head_retry before anything is applied, §4.4.4 invariant
		// (2)), record the apply, write the bindings that move the tree from
		// localHead's trie to V_merge's — sorted by path, markers as unbinds,
		// with auto-version suppressed for this prefix — and only then advance
		// head and the active branch, once, to V_merge.
		//
		// The bindings are the trie diff, not every merged path: a path the
		// merge left at the local head's value is not rewritten, so a live
		// write not yet captured at such a path survives (invariant (1)).
		stale := func() *handler.Response {
			result := types.RevisionMergeResultData{Status: "stale_local_head_retry"}
			resultEntity, _ := result.ToEntity()
			return &handler.Response{Status: 200, Result: resultEntity}
		}
		if resp := h.transcribe(hctx, params.Prefix, "merge", localHead, versionHash, &cascadeWarnings, stale); resp != nil {
			return resp, nil
		}
		var cr *store.CascadeResult
		var resp *handler.Response

		// Store conflict entities (excluded from versioned trie; §6.1 reentrancy).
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
			if existingHash, exists := hctx.LocationIndex.Get(cPath); exists {
				conflict.Supersedes = existingHash
				conflictEntity, _ = conflict.ToEntity()
				conflictHash, _ = hctx.Store.Put(conflictEntity)
			}
			cr, resp = bind(hctx, cPath, conflictHash, "merge")
			if resp != nil {
				return resp, nil
			}
			collectCascadeWarning(cr, cPath, &cascadeWarnings)
		}

		mergedCount := uint64(len(mergedBindings))
		deletedCount := uint64(len(deletions))

		status := "merged"
		if len(conflicts) > 0 {
			status = "merged_with_conflicts"
		}

		var conflictPaths []string
		for _, c := range conflicts {
			conflictPaths = append(conflictPaths, c.Path)
		}

		result := types.RevisionMergeResultData{
			Status:          status,
			Version:         versionHash,
			Conflicts:       conflictPaths,
			MergedCount:     &mergedCount,
			DeletedCount:    &deletedCount,
			CascadeWarnings: cascadeWarnings,
		}
		resultEntity, _ := result.ToEntity()
		return &handler.Response{Status: 200, Result: resultEntity}, nil
	}

	// Dry run.
	mergedCount := uint64(len(mergedBindings))
	deletedCount := uint64(len(deletions))
	status := "would_merge"
	if len(conflicts) > 0 {
		status = "would_conflict"
	}
	var conflictPaths []string
	for _, c := range conflicts {
		conflictPaths = append(conflictPaths, c.Path)
	}
	result := types.RevisionMergeResultData{
		Status:       status,
		Conflicts:    conflictPaths,
		MergedCount:  &mergedCount,
		DeletedCount: &deletedCount,
	}
	resultEntity, _ := result.ToEntity()
	return &handler.Response{Status: 200, Result: resultEntity}, nil
}

// stampCallerSide records on every conflict which side is the head of the
// peer running the operation (EXTENSION-REVISION 3.17 H-9, PROPOSAL-A-KEPT-
// VERSION-KEEPS-EVERY-BYTE-IT-NAMES-AND-A-CONFIG-DELETE-NAMES-ITS-PREFIX
// §3e.1): `local` where the conflict's local entity is from callerHead. Since
// FOLLOWING Am. 11 §22.3 the sides are ordered per path, by content, so the
// answer is per conflict. Every operation that writes a
// system/revision/conflict calls it.
func stampCallerSide(conflicts []types.RevisionConflictData, callerHead hash.Hash) {
	for i := range conflicts {
		conflicts[i].CallerSide = types.ConflictSideRemote
		if conflicts[i].VersionLocal == callerHead {
			conflicts[i].CallerSide = types.ConflictSideLocal
		}
	}
}

// mergeOutcome is a three-way merge's result before anything is applied.
type mergeOutcome struct {
	base      resolvedBase
	merged    map[string]hash.Hash
	deletions []string
	conflicts []types.RevisionConflictData
}

// mergeOf is the three-way merge of the caller's head mine with theirs, as
// a merge (performMerge) and a fast-forward's classification of a merge it
// moves over (classifyMerge) both run it: one base (§3.3, FOLLOWING Am. 11
// §22.4), one order (§2.4, §22.3), one rule (R-4 step 0, the base's rule
// record), and caller_side naming mine's side per conflict. cs receives
// what the merge stores; a merge that will not apply passes a scratch store.
// Errors: *shallowHistoryError, or a walk that could not read a trie.
func mergeOf(ctx context.Context, cs store.ContentStore, hctx *handler.HandlerContext, params types.RevisionMergeParamsData, mine, theirs hash.Hash) (mergeOutcome, error) {
	mineVer, ok := loadVersionFromStore(cs, mine)
	if !ok {
		return mergeOutcome{}, &tree.IncompleteWalkError{Missing: mine}
	}
	theirVer, ok := loadVersionFromStore(cs, theirs)
	if !ok {
		return mergeOutcome{}, &tree.IncompleteWalkError{Missing: theirs}
	}
	base, err := resolveMergeBase(ctx, cs, hctx, params.Prefix, mine, theirs)
	if err != nil {
		return mergeOutcome{}, err
	}

	cfg, hasCfg := loadConfig(hctx, PrefixHash(params.Prefix))
	mergeOrder := "deterministic"
	if hasCfg && cfg.MergeOrder != "" {
		mergeOrder = cfg.MergeOrder
	}
	// Under deterministic the heads are still ordered (normalize_merge_sides),
	// and since §22.3 that order decides nothing at a path: byContent orders
	// each path's two entities. Under caller-perspective the caller's head is
	// local everywhere.
	orderedLocal, orderedRemote := mine, theirs
	localRoot, remoteRoot := mineVer.Root, theirVer.Root
	if mergeOrder == "deterministic" {
		orderedLocal, orderedRemote = normalizeMergeSides(mine, theirs)
		if orderedLocal != mine {
			localRoot, remoteRoot = theirVer.Root, mineVer.Root
		}
	}

	// The merge's rule: per-call fields, then the merge base's rule record
	// (FOLLOWING R-4 step 0), read from the base — a virtual base's root —
	// and never from either head.
	override, err := overrideFor(cs, params, base.name, base.root,
		map[hash.Hash]hash.Hash{mine: mineVer.Root, theirs: theirVer.Root})
	if err != nil {
		return mergeOutcome{}, err
	}
	override.byContent = mergeOrder == "deterministic"

	// Recursive three-way merge — skips unchanged subtrees via hash comparison.
	merged, deletions, conflicts, err := trieMergeBindings(ctx, cs, hctx, params.Prefix, override,
		base.root, localRoot, remoteRoot, orderedLocal, orderedRemote)
	if err != nil {
		// EXTENSION-TREE §3.8 R1: no merge of the half that resolved.
		if iw, ok := tree.AsIncompleteWalk(err); ok {
			err = iw.WithDeclarer(base.root, base.name)
		}
		return mergeOutcome{}, err
	}
	stampCallerSide(conflicts, mine)
	return mergeOutcome{base: base, merged: merged, deletions: deletions, conflicts: conflicts}, nil
}

// normalizeMergeSides returns heads in deterministic order (lower hash first).
func normalizeMergeSides(headA, headB hash.Hash) (hash.Hash, hash.Hash) {
	ab := headA.Bytes()
	bb := headB.Bytes()
	for i := 0; i < len(ab) && i < len(bb); i++ {
		if ab[i] < bb[i] {
			return headA, headB
		}
		if ab[i] > bb[i] {
			return headB, headA
		}
	}
	return headA, headB
}

// applyBindings replaces the tree under prefix with the given bindings.
// Returns the first storage error encountered, if any.
func applyBindings(hctx *handler.HandlerContext, prefix string, bindings map[string]hash.Hash, warnings *[]types.RevisionCascadeWarningData) error {
	// Remove current bindings under prefix (except system/revision/ metadata).
	currentEntries := hctx.LocationIndex.List(prefix)
	for _, entry := range currentEntries {
		relPath := trimPrefix(entry.Path, prefix, hctx.LocalPeerID)
		if relPath != "" {
			cr, err := removeUnlessReserved(hctx, entry.Path, "merge")
			if err != nil {
				return err
			}
			collectCascadeWarning(cr, entry.Path, warnings)
		}
	}

	// Set new bindings.
	for relPath, h := range bindings {
		cr, err := hctx.TreeSet(prefix+relPath, h, "merge")
		if err != nil {
			return err
		}
		collectCascadeWarning(cr, prefix+relPath, warnings)
	}
	return nil
}
