package revision

import (
	"context"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// handleFetch implements the fetch operation per EXTENSION-REVISION v2.1 §4.4.6:
// the RESPONDER half, which writes nothing. With `remote` set, fetch is the
// follower half instead (handleFetchClient).
// Returns version entries + root trie nodes.
func (h *Handler) handleFetch(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if resp := checkContext(hctx); resp != nil {
		return resp, nil
	}

	var params types.RevisionFetchParamsData
	if len(req.Params.Data) > 0 {
		if err := ecf.Decode(req.Params.Data, &params); err != nil {
			resp, _ := handler.NewErrorResponse(400, "invalid_params", "could not decode fetch params")
			return resp, nil
		}
	}

	if params.Prefix == "" {
		resp, _ := handler.NewErrorResponse(400, "invalid_params", "prefix is required")
		return resp, nil
	}
	// `remote` set: the follower half, which receives and writes the
	// remote-tracking reference (handleFetchClient, pull.go).
	if params.Remote != "" {
		return h.handleFetchClient(ctx, hctx, params)
	}
	params.Prefix = resolvePrefix(params.Prefix, string(hctx.LocalPeerID))
	ph := PrefixHash(params.Prefix)

	if resp := hctx.CheckCallerPath("fetch", params.Prefix); resp != nil {
		return resp, nil
	}
	if resp := historyRefusal(hctx, params.Prefix, "fetch"); resp != nil {
		return resp, nil
	}

	// H-11 item 3: an apply left unfinished at this prefix completes before
	// the prefix is served.
	if resp := h.settlePrefix(hctx, params.Prefix); resp != nil {
		return resp, nil
	}

	// H-12's cursor (KEPT §3f.4; arch -21-r G-20d-2): with `frontier`, the
	// walk begins AT each listed version, inclusive, instead of the head, and
	// still stops at `since`. Each must be a version of this prefix's history
	// — reachable from one of its references — or the answer is the one a
	// version not held gets: 404 version_not_found.
	starts := params.Frontier
	if len(starts) > 0 {
		anchors := versionAnchors(hctx, ph)
		for _, f := range starts {
			if _, held := loadVersion(hctx, f); !held || !reachableFrom(hctx, anchors, f) {
				resp, _ := handler.NewErrorResponse(404, "version_not_found", "version not found")
				return resp, nil
			}
		}
	}

	head, ok := hctx.LocationIndex.Get(headPath(ph))
	if !ok {
		result := types.RevisionFetchResultData{}
		resultEntity, _ := result.ToEntity()
		env := entity.Envelope{Root: resultEntity}
		envEntity, _ := env.ToEntity()
		return &handler.Response{Status: 200, Result: envEntity}, nil
	}

	limit := 0
	if params.Depth != nil {
		limit = int(*params.Depth)
	}

	if len(starts) == 0 {
		starts = []hash.Hash{head}
	}
	// H-15 (KEPT §3k.2): a `since` that is not a version of this prefix's
	// history is a watermark this peer cannot place, not a fault: the walk
	// runs as if none were given, and has_more stays exact. A version held
	// here for another history would otherwise cut its ancestors out of this
	// one's walk.
	since := params.Since
	if !since.IsZero() {
		if _, held := loadVersion(hctx, since); !held || !reachableFrom(hctx, versionAnchors(hctx, ph), since) {
			since = hash.Hash{}
		}
	}
	_, versionHashes, hasMore := walkHistoryFrom(hctx.Store, starts, limit, since)

	included := make(map[hash.Hash]entity.Entity)
	// The root trie node of each version is included under the predicate
	// fetch-entities serves it by (pathReader): a root with ANY binding
	// beneath it bound at a path the principal may not `get` is omitted
	// (A-67 §14.1, the mixed-node row; arch -21-r G-20d-4), and the follower
	// that asks for it is answered `missing`. A principal whose `get` covers
	// the whole prefix gets every root, as before.
	rd := newPathReader(hctx, params.Prefix)
	for _, vh := range versionHashes {
		ent, ok := hctx.Store.Get(vh)
		if !ok {
			continue
		}
		included[vh] = ent

		// Include root trie node for each version.
		ver, err := types.RevisionEntryDataFromEntity(ent)
		if err != nil {
			continue
		}
		if !rd.servableNode(ver.Root) {
			continue
		}
		if trieEnt, ok := hctx.Store.Get(ver.Root); ok {
			included[ver.Root] = trieEnt
		}
	}

	// has_more is §3f.4's: a version reachable from the walk's start, and
	// not at `since`, was not returned (walkHistoryFrom). It was "the page is
	// full", which answered true for a history of exactly `depth` versions.
	result := types.RevisionFetchResultData{
		Head:     head,
		Versions: versionHashes,
		HasMore:  &hasMore,
	}
	resultEntity, _ := result.ToEntity()

	// Wrap in system/envelope: domain entities in inner envelope, protocol envelope stays clean.
	env := entity.Envelope{Root: resultEntity, Included: included}
	envEntity, err := env.ToEntity()
	if err != nil {
		resp, _ := handler.NewErrorResponse(500, "internal_error", "failed to create envelope entity")
		return resp, nil
	}
	return &handler.Response{Status: 200, Result: envEntity}, nil
}

// handleFetchEntities implements fetch-entities per EXTENSION-REVISION v2.1 §4.4.7.
// Hash-validated incremental entity retrieval.
func (h *Handler) handleFetchEntities(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if resp := checkContext(hctx); resp != nil {
		return resp, nil
	}

	var params types.RevisionFetchEntitiesParamsData
	if len(req.Params.Data) > 0 {
		if err := ecf.Decode(req.Params.Data, &params); err != nil {
			resp, _ := handler.NewErrorResponse(400, "invalid_params", "could not decode fetch-entities params")
			return resp, nil
		}
	}

	if params.Prefix == "" {
		resp, _ := handler.NewErrorResponse(400, "invalid_params", "prefix is required")
		return resp, nil
	}
	params.Prefix = resolvePrefix(params.Prefix, string(hctx.LocalPeerID))

	if params.Snapshot.IsZero() {
		resp, _ := handler.NewErrorResponse(400, "invalid_params", "snapshot (trie root) is required")
		return resp, nil
	}

	if resp := hctx.CheckCallerPath("fetch-entities", params.Prefix); resp != nil {
		return resp, nil
	}

	// The snapshot is admitted first (A-67 §12.3, the fetch-entities row): the
	// root of a version reachable from a reference of this prefix's history,
	// which the principal may read. An inadmissible snapshot answers exactly
	// as a snapshot not held: 404 snapshot_not_found (A-67 DRAFT 3 Amendment 2
	// §14.1, "one answer for not held, per object"; arch -21-r §5 — it was 200
	// with every requested hash missing). `missing` is per hash, inside an
	// admitted snapshot only.
	//
	// Then readability (pathReader): a leaf is served only if the principal
	// may `get` a path it is bound at in this trie, and a node only if the
	// principal may read every binding beneath it (§14.1's mixed-node row). An
	// unservable hash is answered exactly as a hash not in the trie —
	// `missing`, never a distinct refusal.
	if !rootAdmitted(hctx, params.Prefix, PrefixHash(params.Prefix), params.Snapshot) {
		resp, _ := handler.NewErrorResponse(404, "snapshot_not_found", "snapshot not found")
		return resp, nil
	}
	validHashes := collectTrieHashes(hctx, params.Snapshot)
	if rd := newPathReader(hctx, params.Prefix); !rd.all {
		rd.walk(params.Snapshot)
		for h := range validHashes {
			if !rd.serves(h) {
				delete(validHashes, h)
			}
		}
	}

	// The response respects the connection's frame budget (the frame-budget
	// proposal DRAFT 2 D-1): what does not fit is deferred, an entity alone
	// over the budget is missing and too_large (D-5), and a hash outside the
	// admitted trie or not held is missing at every budget.
	split := handler.NewBudgetSplit(handler.FrameBudget(hctx), len(params.Hashes))
	included := make(map[hash.Hash]entity.Entity)

	for _, reqHash := range params.Hashes {
		if !validHashes[reqHash] {
			// Not in trie — skip (security: don't proxy arbitrary content store access).
			split.NotServed(reqHash)
			continue
		}
		ent, ok := hctx.Store.Get(reqHash)
		if !ok {
			split.NotServed(reqHash)
			continue
		}
		if split.Overflowed() {
			split.Defer(reqHash)
			continue
		}
		raw, err := ecf.Encode(ent)
		if err != nil {
			resp, _ := handler.NewErrorResponse(500, "internal_error", "encode entity: "+err.Error())
			return resp, nil
		}
		if split.Offer(reqHash, uint64(len(raw))) {
			included[reqHash] = ent
		}
	}

	result := types.RevisionFetchEntitiesResultData{
		Found:    split.Found,
		Missing:  split.Missing,
		Deferred: split.Deferred,
		TooLarge: split.TooLarge,
	}
	resultEntity, _ := result.ToEntity()

	// Wrap in system/envelope: domain entities in inner envelope, protocol envelope stays clean.
	env := entity.Envelope{Root: resultEntity, Included: included}
	envEntity, err := env.ToEntity()
	if err != nil {
		resp, _ := handler.NewErrorResponse(500, "internal_error", "failed to create envelope entity")
		return resp, nil
	}
	return &handler.Response{Status: 200, Result: envEntity}, nil
}

// collectTrieHashes collects all entity hashes referenced by a trie (nodes + bindings).
// Under v4.0 HAMT shape, bucket entries carry leaf value_hashes directly
// (no per-node Binding field) and link entries point at sub-nodes.
func collectTrieHashes(hctx *handler.HandlerContext, rootHash hash.Hash) map[hash.Hash]bool {
	valid := make(map[hash.Hash]bool)
	var walk func(h hash.Hash)
	walk = func(h hash.Hash) {
		if h.IsZero() || valid[h] {
			return
		}
		valid[h] = true
		node, ok := tree.LoadTrieNode(hctx.Store, h)
		if !ok {
			return
		}
		for _, entry := range node.Data {
			if entry.IsBucket() {
				for _, t := range entry.Bucket {
					valid[t.ValueHash] = true
				}
			} else {
				walk(*entry.Link)
			}
		}
	}
	walk(rootHash)
	return valid
}

// handlePush implements the push operation per EXTENSION-REVISION v2.1 §4.4.8.
func (h *Handler) handlePush(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if resp := checkContext(hctx); resp != nil {
		return resp, nil
	}

	var params types.RevisionPushParamsData
	if len(req.Params.Data) > 0 {
		if err := ecf.Decode(req.Params.Data, &params); err != nil {
			resp, _ := handler.NewErrorResponse(400, "invalid_params", "could not decode push params")
			return resp, nil
		}
	}

	if params.Prefix == "" {
		resp, _ := handler.NewErrorResponse(400, "invalid_params", "prefix is required")
		return resp, nil
	}
	params.Prefix = resolvePrefix(params.Prefix, string(hctx.LocalPeerID))
	ph := PrefixHash(params.Prefix)

	if resp := hctx.CheckCallerPath("push", params.Prefix); resp != nil {
		return resp, nil
	}

	// H-11 item 3: an apply left unfinished at this prefix completes before
	// the prefix is served.
	if resp := h.settlePrefix(hctx, params.Prefix); resp != nil {
		return resp, nil
	}

	// Get local head.
	localHead, hasLocalHead := hctx.LocationIndex.Get(headPath(ph))
	if !hasLocalHead {
		result := types.RevisionPushResultData{Status: "nothing_to_push"}
		resultEntity, _ := result.ToEntity()
		return &handler.Response{Status: 200, Result: resultEntity}, nil
	}

	// The pointer push writes is the one pull writes, and names a peer the
	// same way (FOLLOWING DRAFT 2 §11.3). Before this, any string was bound
	// under remotes/, separators and dot segments included.
	if resp := validRemoteName(params.Remote, "push"); resp != nil {
		return resp, nil
	}

	// Get remote head for the specified remote.
	remoteHead, hasRemote := hctx.LocationIndex.Get(remotePath(ph, params.Remote))

	if hasRemote && localHead == remoteHead {
		result := types.RevisionPushResultData{Status: "up_to_date"}
		resultEntity, _ := result.ToEntity()
		return &handler.Response{Status: 200, Result: resultEntity}, nil
	}

	if hasRemote {
		rel := checkRelationship(hctx.Store, localHead, remoteHead)
		switch rel {
		case "behind":
			result := types.RevisionPushResultData{Status: "behind", Message: "local is behind remote; pull first"}
			resultEntity, _ := result.ToEntity()
			return &handler.Response{Status: 200, Result: resultEntity}, nil
		case "diverged":
			result := types.RevisionPushResultData{Status: "diverged", Message: "local and remote have diverged; merge first"}
			resultEntity, _ := result.ToEntity()
			return &handler.Response{Status: 200, Result: resultEntity}, nil
		}
	}

	// Count versions to push.
	_, versionHashes := walkHistory(hctx.Store, localHead, 0, remoteHead)
	vCount := uint64(len(versionHashes))

	// Update remote head pointer.
	if _, resp := bind(hctx, remotePath(ph, params.Remote), localHead, "push"); resp != nil {
		return resp, nil
	}

	result := types.RevisionPushResultData{
		Status:   "pushed",
		Versions: &vCount,
	}
	resultEntity, _ := result.ToEntity()
	return &handler.Response{Status: 200, Result: resultEntity}, nil
}
