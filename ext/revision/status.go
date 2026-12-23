package revision

import (
	"context"
	"strings"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// handleStatus implements the status operation per EXTENSION-REVISION v2.1 §4.4.3.
func (h *Handler) handleStatus(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if resp := checkContext(hctx); resp != nil {
		return resp, nil
	}

	var params types.RevisionStatusParamsData
	if len(req.Params.Data) > 0 {
		if err := ecf.Decode(req.Params.Data, &params); err != nil {
			resp, _ := handler.NewErrorResponse(400, "invalid_params", "could not decode status params")
			return resp, nil
		}
	}

	if params.Prefix == "" {
		resp, _ := handler.NewErrorResponse(400, "invalid_params", "prefix is required")
		return resp, nil
	}

	params.Prefix = resolvePrefix(params.Prefix, string(hctx.LocalPeerID))
	ph := PrefixHash(params.Prefix)

	if resp := hctx.CheckCallerPath("status", params.Prefix); resp != nil {
		return resp, nil
	}
	// A-67 §15.3: status discloses the history's references (head, remotes).
	if resp := historyRefusal(hctx, params.Prefix, "status"); resp != nil {
		return resp, nil
	}

	// H-11 item 3: an apply left unfinished at this prefix completes before
	// the prefix is served.
	if resp := h.settlePrefix(hctx, params.Prefix); resp != nil {
		return resp, nil
	}

	headVal, _ := hctx.LocationIndex.Get(headPath(ph))

	// Read remotes.
	remotes := make(map[string]hash.Hash)
	remotePrefix := "system/revision/" + ph + "/remotes/"
	remoteEntries := hctx.LocationIndex.List(remotePrefix)
	for _, entry := range remoteEntries {
		rest := trimPrefix(entry.Path, remotePrefix, hctx.LocalPeerID)
		if rest == "" {
			continue
		}
		remotes[rest] = entry.Hash
	}

	// FOLLOWING Am. 4 §14.1 (arch -11-o §1.2): status reports the follower's
	// state against each remote pointer, and a relationship the walk cannot
	// establish across a shallow boundary is no answer — a follower that
	// cannot tell must not be told it is diverged. status answers 409
	// shallow_history naming the smallest such version, over every remote.
	var shallow hash.Hash
	for _, ptr := range remotes {
		if _, sv := checkRelationship(hctx.Store, headVal, ptr); !sv.IsZero() {
			if shallow.IsZero() || hashLess(sv, shallow) {
				shallow = sv
			}
		}
	}
	if !shallow.IsZero() {
		return shallowHistory("status", shallow), nil
	}

	// A-67 §15.3 (-L Amendment 3 item 6): status answers per path. A path
	// the principal may not `get` is not counted as a conflict or as
	// pending, and is not named as a keep-both path.
	rd := newPathReader(hctx, params.Prefix)

	// Count conflicts.
	var conflicts uint64
	cPrefix := conflictListPrefix(ph)
	for _, entry := range hctx.LocationIndex.List(cPrefix) {
		if rd.mayRead(trimPrefix(entry.Path, cPrefix, hctx.LocalPeerID)) {
			conflicts++
		}
	}

	// Pending changes: compare current trie root against head's root.
	var pending uint64
	if !headVal.IsZero() {
		ver, ok := loadVersion(hctx, headVal)
		if ok {
			currentRoot, err := computeTrieRoot(hctx, params.Prefix, nil)
			if err == nil && currentRoot != ver.Root {
				// Count actual path differences by collecting bindings.
				headBindings, werr := trieToBindings(hctx.Store, ver.Root)
				if werr != nil {
					// EXTENSION-TREE §3.8 R1: no pending count from a
					// half-read head trie.
					if iw, ok := tree.AsIncompleteWalk(werr); ok {
						werr = iw.WithDeclarer(ver.Root, headVal)
					}
					return walkFailure("status", werr), nil
				}
				currentBindings := computeBindingsMap(hctx, params.Prefix)
				pending = countDifferences(readableBindings(rd, headBindings), readableBindings(rd, currentBindings))
			}
		}
	}

	// Collect keep-both paths per R4 status surfacing.
	var keepBothPaths []string
	currentBindings := computeBindingsMap(hctx, params.Prefix)
	for path := range currentBindings {
		if strings.Contains(path, ".keep-both-") && rd.mayRead(path) {
			keepBothPaths = append(keepBothPaths, path)
		}
	}

	status := types.RevisionStatusData{
		Prefix:        params.Prefix,
		Head:          headVal,
		Remotes:       remotes,
		Conflicts:     conflicts,
		Pending:       pending,
		KeepBothPaths: keepBothPaths,
	}

	resultEntity, err := status.ToEntity()
	if err != nil {
		resp, _ := handler.NewErrorResponse(500, "internal_error", "failed to create status entity")
		return resp, nil
	}

	return &handler.Response{
		Status: 200,
		Result: resultEntity,
	}, nil
}

// readableBindings is the subset of bindings (keys relative to rd's prefix)
// the principal may read.
func readableBindings(rd *pathReader, bindings map[string]hash.Hash) map[string]hash.Hash {
	if rd.all {
		return bindings
	}
	out := make(map[string]hash.Hash, len(bindings))
	for k, v := range bindings {
		if rd.mayRead(k) {
			out[k] = v
		}
	}
	return out
}

// countDifferences counts the number of differences between two binding maps.
func countDifferences(a, b map[string]hash.Hash) uint64 {
	var count uint64
	for path, hashA := range a {
		hashB, ok := b[path]
		if !ok || hashA != hashB {
			count++
		}
	}
	for path := range b {
		if _, ok := a[path]; !ok {
			count++
		}
	}
	return count
}
