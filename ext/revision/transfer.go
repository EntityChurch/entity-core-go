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
	var sinceIn []hash.Hash
	if len(req.Params.Data) > 0 {
		var err error
		if params, sinceIn, err = decodeFetchParams(req.Params.Data); err != nil {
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
		return h.handleFetchClient(ctx, hctx, params, sinceIn)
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
	// walk begins AT each listed version, inclusive, instead of the head.
	// Each listed version is returned, and the walk from it still stops at
	// `since` (FOLLOWING §28.2). Each must be a version of this prefix's history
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

	// A prefix that has a history and no head (a follower that fetched and
	// never went in) is served: the frontier was checked against the
	// history above, the walk runs from it, and the answer carries no head
	// (REVISION 3.18 §4.4.6). Without a frontier there is nowhere to start.
	head, ok := hctx.LocationIndex.Get(headPath(ph))
	if !ok && len(starts) == 0 {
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
	// one's walk. `since` is a list (per-file DRAFT 5 §12.4): a member this
	// peer cannot place is dropped alone.
	var since []hash.Hash
	sinceDropped := false
	var anchors []hash.Hash
	for _, s := range sinceIn {
		if s.IsZero() {
			continue
		}
		if anchors == nil {
			anchors = versionAnchors(hctx, ph)
		}
		if _, held := loadVersion(hctx, s); !held || !reachableFrom(hctx, anchors, s) {
			if fetchDropWhy != nil {
				fetchDropWhy(hctx, ph, s, held)
			}
			sinceDropped = true
			continue
		}
		since = append(since, s)
	}
	_, versionHashes, hasMore := walkHistoryFrom(hctx.Store, starts, limit, since, len(params.Frontier) > 0)

	// The frame budget (§4.4.6): versions in walk order while they fit in
	// one frame, and at least one; a cut sets has_more. Each costs its own
	// bytes, its root node's when served, and its hash in the list and the
	// included map.
	budget := handler.NewBudgetSplit(handler.FrameBudget(hctx), 0).Limit()
	rd := newPathReader(hctx, params.Prefix)
	var used uint64
	for i, vh := range versionHashes {
		size := fetchCost(hctx, rd, vh)
		if i > 0 && used+size > budget {
			versionHashes = versionHashes[:i]
			hasMore = true
			break
		}
		used += size
	}

	if fetchObserved != nil {
		fetchObserved(len(params.Frontier) > 0, len(sinceIn) > 0, sinceDropped, len(versionHashes))
	}

	included := make(map[hash.Hash]entity.Entity)
	// The root trie node of each version is included under the predicate
	// fetch-entities serves it by (pathReader): a root with ANY binding
	// beneath it bound at a path the principal may not `get` is omitted
	// (A-67 §14.1, the mixed-node row; arch -21-r G-20d-4), and the follower
	// that asks for it is answered `missing`. A principal whose `get` covers
	// the whole prefix gets every root, as before.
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
	// either listed in `frontier` or not behind `since`, was not returned
	// (walkHistoryFrom; FOLLOWING §28.2). It was "the page is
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

// fetchObserved, when set, is told of every fetch page served: whether it
// continued a walk (frontier given), whether a since was given and whether
// it was dropped as unplaceable (H-15), and how many versions were served.
// Nil in every build but a counting one (fetchcount.go; arch -16-n A-16n-1).
var fetchObserved func(page, sinceGiven, sinceDropped bool, served int)

// fetchReceived, when set, is told of every fetch page a follower received:
// the versions served, and how many of them it already held (a version it
// had from another peer, which `since` named no ancestor of); and the bytes
// of the entities the page included, and of those it already held. Counting
// builds only.
var fetchReceived func(served, alreadyHeld, bytes, heldBytes int)

// fetchDropWhy, when set, is told why a since was dropped (diagnostic).
var fetchDropWhy func(hctx *handler.HandlerContext, ph string, since hash.Hash, held bool)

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

	if resp := hctx.CheckCallerPath("push", params.Prefix); resp != nil {
		return resp, nil
	}

	// The pointer push would write is the one pull writes, and names a peer
	// the same way (FOLLOWING DRAFT 2 §11.3). Before this, any string was
	// bound under remotes/, separators and dot segments included.
	if resp := validRemoteName(params.Remote, "push"); resp != nil {
		return resp, nil
	}

	// FOLLOWING Am. 2 §12.2, R-8: remotes/{peer_id} is written only on
	// evidence that the remote holds the version, and a peer whose push
	// cannot send answers 501 until it can. go's push never contacted the
	// remote: it bound the local head at the remote's pointer and answered
	// pushed, so a later pull (H-15) walked from a version the remote did not
	// hold (go -10-j §3.4). What push is under R-1 is open (Q9); nothing is
	// written here until it sends and the remote answers that it holds the head.
	resp, _ := handler.NewErrorResponse(501, "unsupported_operation",
		"revision/push: this peer's push cannot send to a remote yet, so it writes no remote pointer (FOLLOWING R-8); fetch from the remote to record what it holds")
	return resp, nil
}

// fetchCost is what one version adds to a fetch response: the version
// entry's encoded bytes, its root node's when it is served, and its hash in
// the versions list and twice in the included map.
func fetchCost(hctx *handler.HandlerContext, rd *pathReader, vh hash.Hash) uint64 {
	const perHash = 3 * 40
	cost := uint64(perHash)
	ent, ok := hctx.Store.Get(vh)
	if !ok {
		return cost
	}
	if raw, err := ecf.Encode(ent); err == nil {
		cost += uint64(len(raw))
	}
	ver, err := types.RevisionEntryDataFromEntity(ent)
	if err != nil || !rd.servableNode(ver.Root) {
		return cost
	}
	if node, ok := hctx.Store.Get(ver.Root); ok {
		if raw, err := ecf.Encode(node); err == nil {
			cost += uint64(len(raw)) + perHash
		}
	}
	return cost
}
