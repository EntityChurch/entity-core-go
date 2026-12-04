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

// handleFetchDiff is the chain-expressible incremental-sync op
// (PROPOSAL-TREE-EXTRACT-SINCE Amendment 1 / Option E). Standalone
// revision-layer op that bundles the diff closure between the caller's
// supplied base version and the executing peer's current head for
// `Prefix`, returning a `system/envelope` entity wrapping a snapshot of
// the target root.
//
// Why it lives in revision (not tree): the op's input is a version
// hash, and version→trie-root deref is the revision extension's job.
// Putting it in tree (the original `tree:extract.since`) required the
// chain author to deref version→root before dispatch, which is not
// expressible in the continuation transform_ops vocab. See
// PROPOSAL-TREE-EXTRACT-SINCE.md Amendment 1.
//
// Params shape (Shape B): Base is supplied; Target is implicit
// (executing peer's local head). Chain authors wire
// base=$notification.previous_hash; prefix is static. Continuation
// inject-mode supports exactly one dynamic field, so this shape is
// the one chain-expressible variant.
//
// Errors:
//   - 400 invalid_params   — prefix missing or undecodable params
//   - 403 capability_denied — caller lacks fetch-diff cap on prefix
//   - 404 no_local_state   — no revision head bound for prefix
//   - 404 base_not_found   — base not admitted: not held, held for another
//     history, or not a version (A-67: one answer for all three)
//   - 500 internal_error   — head version entry missing/undecodable
func (h *Handler) handleFetchDiff(_ context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if resp := checkContext(hctx); resp != nil {
		return resp, nil
	}

	// fetch-diff reads the *executing* peer's local head. Both calling
	// patterns are legitimate:
	//
	//   - Local dispatch — receiver-local query (recipe author asks
	//     "what's MY diff against this base?"). Executing peer = caller.
	//
	//   - Cross-peer dispatch — the canonical Form 1 follower pattern
	//     per GUIDE-REVISION-AUTO-VERSION §4 lines 105-108: a follower
	//     (B) dispatches fetch-diff at the leader (A) so A returns A's
	//     diff between base and A's current head. Executing peer = A
	//     (the source) is exactly what the follower wants.
	//
	// Prior to this fix a blanket "ConnectionState != nil → reject"
	// guard (commit a1bb154, per the CAS-mirroring exploration Q5)
	// forbade the GUIDE-canonical Form 1 chain. The
	// trap that motivated the guard (recipe-author confusion between
	// "MY head" vs "leader's head") is a *recipe-author* concern, not
	// a primitive-level invariant. Cross-peer fetch-diff is documented
	// elsewhere (GUIDE §4) as the canonical follower-pattern wire op.

	var params types.RevisionFetchDiffParamsData
	if len(req.Params.Data) > 0 {
		if err := ecf.Decode(req.Params.Data, &params); err != nil {
			resp, _ := handler.NewErrorResponse(400, "invalid_params",
				"could not decode fetch-diff params")
			return resp, nil
		}
	}
	if params.Prefix == "" {
		resp, _ := handler.NewErrorResponse(400, "invalid_params", "prefix is required")
		return resp, nil
	}
	params.Prefix = resolvePrefix(params.Prefix, string(hctx.LocalPeerID))

	if resp := hctx.CheckCallerPath("fetch-diff", params.Prefix); resp != nil {
		return resp, nil
	}
	if resp := historyRefusal(hctx, params.Prefix, "fetch-diff"); resp != nil {
		return resp, nil
	}

	// H-11 item 3: an apply left unfinished at this prefix completes before
	// the prefix is served.
	if resp := h.settlePrefix(hctx, params.Prefix); resp != nil {
		return resp, nil
	}

	// Resolve executing peer's current head → trie root (= target).
	ph := PrefixHash(params.Prefix)
	headP := "system/revision/" + ph + "/head"
	headHash, ok := hctx.LocationIndex.Get(headP)
	if !ok {
		resp, _ := handler.NewErrorResponse(404, "no_local_state",
			"no revision head bound for prefix: "+params.Prefix)
		return resp, nil
	}
	targetVer, ok := loadVersion(hctx, headHash)
	if !ok {
		resp, _ := handler.NewErrorResponse(500, "internal_error",
			"revision head version entry missing or undecodable")
		return resp, nil
	}
	targetRoot := targetVer.Root

	// Resolve Base. Zero → bootstrap (diff against empty).
	//
	// The base is admitted first (A-67 §3, §12.3; core -L Amendment 3):
	//   - READABLE: a version reachable from a reference of this prefix's
	//     history, which the principal may read — its trie is read from the
	//     store, because the operation that wrote the reference admitted it;
	//   - SUPPLIED: a version the caller carried — its trie is read ONLY from
	//     what the caller carried (a version admits no trie by itself, item
	//     2), so the skip set says nothing about what this peer holds.
	// Anything else — not held, held for another history, or held and not a
	// version — answers 404 base_not_found, identically. base_not_a_version
	// is retired: it was an oracle over the store.
	notFound := func() *handler.Response {
		resp, _ := handler.NewErrorResponse(404, "base_not_found",
			"the specified base version is not held for this prefix's history and was not carried; "+
				"omit base for the full closure")
		return resp
	}
	skip := make(map[hash.Hash]bool)
	if !params.Base.IsZero() {
		if versionReachable(hctx, params.Prefix, ph, params.Base) {
			baseVer, ok := loadVersion(hctx, params.Base)
			if !ok {
				return notFound(), nil
			}
			tree.CollectReachableHashes(hctx.Store, baseVer.Root, skip)
		} else {
			carried := carriedByHash(hctx.Included)
			baseEnt, ok := carried[params.Base]
			if !ok {
				return notFound(), nil
			}
			baseVer, err := types.RevisionEntryDataFromEntity(baseEnt)
			if err != nil || baseEnt.Type != types.TypeRevisionEntry {
				return notFound(), nil
			}
			collectCarriedTrie(carried, baseVer.Root, skip)
		}
	}
	included := make(map[hash.Hash]entity.Entity)
	// EXTENSION-TREE §3.8 R1: a head-trie node this closure must carry and
	// cannot resolve is 502 incomplete_walk, never a shorter envelope. The
	// skip set above stays tolerant: a base node it cannot load only ships
	// more.
	if err := tree.CollectTrieEntitiesExcept(hctx.Store, targetRoot, skip, included); err != nil {
		if iw, ok := tree.AsIncompleteWalk(err); ok {
			err = iw.WithDeclarer(targetRoot, headHash)
		}
		return walkFailure("fetch-diff", err), nil
	}
	// Readable is per path (core -L Amendment 3 item 6; pathReader), with a
	// base and without one: a leaf the principal may not `get` at any path
	// it is bound at in the target trie is not carried, nor a node whose
	// whole subtree is bound under such paths.
	rd := newPathReader(hctx, params.Prefix)
	if !rd.all {
		rd.walk(targetRoot)
		for h := range included {
			if !rd.serves(h) {
				delete(included, h)
			}
		}
	}
	// A-67 Am. 2 §14.1 ("TREE §6.2, a withheld leaf"; G-20d-8): a leaf this
	// closure carries and cannot resolve is 502 incomplete_walk declared by
	// its bucket node. Judged AFTER the readable filter, so a leaf withheld
	// because the principal may not read it and one not held here answer
	// alike (-L Amendment 3 item 5); the collector above stays tolerant for
	// that reason.
	if err := missingCarriedLeaf(hctx, included, skip, rd); err != nil {
		if iw, ok := tree.AsIncompleteWalk(err); ok {
			err = iw.WithDeclarer(targetRoot, headHash)
		}
		return walkFailure("fetch-diff", err), nil
	}

	snap := types.SnapshotData{Root: targetRoot}
	snapEntity, sErr := snap.ToEntity()
	if sErr != nil {
		return nil, sErr
	}
	env := entity.Envelope{Root: snapEntity, Included: included}
	envEntity, eErr := env.ToEntity()
	if eErr != nil {
		return nil, eErr
	}
	return &handler.Response{Status: 200, Result: envEntity}, nil
}

// missingCarriedLeaf returns the first leaf a served node of included binds
// that the principal may read, is not in skip, and is not held: the closure
// would ship a root whose walk reaches an entity outside included.
func missingCarriedLeaf(hctx *handler.HandlerContext, included map[hash.Hash]entity.Entity, skip map[hash.Hash]bool, rd *pathReader) error {
	for nh, ent := range included {
		node, err := types.SnapshotNodeDataFromEntity(ent)
		if err != nil || ent.Type != types.TypeTreeSnapshotNode {
			continue
		}
		for _, entry := range node.Data {
			if !entry.IsBucket() {
				continue
			}
			for _, t := range entry.Bucket {
				if skip[t.ValueHash] || !rd.serves(t.ValueHash) {
					continue
				}
				if _, ok := included[t.ValueHash]; !ok {
					return &tree.IncompleteWalkError{Missing: t.ValueHash, DeclaredBy: nh}
				}
			}
		}
	}
	return nil
}
