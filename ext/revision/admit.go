package revision

import (
	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// admitWalkLimit bounds the reachability walk of admitVersion: the number of
// distinct versions it loads, summed over every reference it starts from. A
// version further from every reference than this is NOT admitted — the bound
// fails closed, and the answer is the one a version not held gets. A var only
// so a test can lower it (TestA67_WalkIsBounded).
var admitWalkLimit = 1 << 16

// supplied is the set of hashes the caller carried in this operation, keyed by
// the hash the PEER computed from each entity — never by a map key the
// request chose (A-67 §1 TREE row, core -L §3 "supplied").
type supplied map[hash.Hash]struct{}

// suppliedFrom records every entity of an envelope's `included` (and its root)
// by its content hash, recomputed (entity.Validate). An entity whose carried
// hash does not recompute is not supplied.
func suppliedFrom(env entity.Envelope) supplied {
	s := make(supplied, len(env.Included)+1)
	add := func(e entity.Entity) {
		if e.Validate() == nil {
			s[e.ContentHash] = struct{}{}
		}
	}
	for _, e := range env.Included {
		add(e)
	}
	if env.Root.Type != "" {
		add(env.Root)
	}
	return s
}

// admitVersion is core -L (Amendment 2) at EXTENSION-REVISION, A-67 DRAFT 3
// §1/§2/§3's version rows: a version hash the caller NAMES is admitted only if
//
//   - SUPPLIED: it was carried in this operation (sup), or
//   - READABLE: the principal may read the history of `prefix` (its `get` on
//     the prefix, historyReadable) AND the version is reachable, by parent
//     links, from a reference that history keeps — its head, its branches,
//     its tags (versionAnchors).
//
// Holding a version admits it for no one, and no operation searches the store
// for it: the walk starts only at the named prefix's references. The caller
// answers an inadmissible version exactly as it answers a version not held.
//
// prefix is the absolute prefix the request names; ph its prefix hash.
func admitVersion(hctx *handler.HandlerContext, prefix, ph string, v hash.Hash, sup supplied) bool {
	if v.IsZero() {
		return false
	}
	if _, ok := sup[v]; ok {
		return true
	}
	if !historyReadable(hctx, prefix) {
		return false
	}
	return reachableFrom(hctx, versionAnchors(hctx, ph), v)
}

// historyReadable reports whether the principal may read prefix: its own
// capability covers `system/tree` `get` on the prefix (the COMPUTE Phase 2b
// model A-67 §0 names — the principal's reach, not the revision handler's
// serve bound, because the question is what the principal could already
// read). No principal capability (an in-process call) reads; one that is
// present and does not decode, or whose granter frame does not resolve,
// reads nothing.
func historyReadable(hctx *handler.HandlerContext, prefix string) bool {
	return principalMayGet(hctx, prefix)
}

// principalMayGet is the principal's `system/tree` `get` on path.
func principalMayGet(hctx *handler.HandlerContext, path string) bool {
	if hctx.CallerCapability.ContentHash.IsZero() {
		return true
	}
	capData, err := types.CapabilityTokenDataFromEntity(hctx.CallerCapability)
	if err != nil {
		return false
	}
	frame, err := hctx.CallerGranterFrame()
	if err != nil {
		return false
	}
	return capability.CheckPathPermission("get", path, capData, "system/tree", hctx.LocalPeerID, frame)
}

// versionAnchors is every reference the prefix's history keeps that counts as
// an anchor: head, branches/*, tags/*. Remote-tracking references
// (remotes/*) are deliberately NOT anchors: nothing validates what is written
// there (entity-core-go ROUTING-2026-11-20-b L-1), so counting them would make
// a direct write there an admission.
func versionAnchors(hctx *handler.HandlerContext, ph string) []hash.Hash {
	var out []hash.Hash
	if head, ok := hctx.LocationIndex.Get(headPath(ph)); ok {
		out = append(out, head)
	}
	for _, e := range hctx.LocationIndex.List(branchListPrefix(ph)) {
		out = append(out, e.Hash)
	}
	for _, e := range hctx.LocationIndex.List(tagListPrefix(ph)) {
		out = append(out, e.Hash)
	}
	return out
}

// reachableFrom walks parent links breadth-first from every anchor and
// reports whether target is met, loading at most admitWalkLimit versions.
func reachableFrom(hctx *handler.HandlerContext, anchors []hash.Hash, target hash.Hash) bool {
	visited := make(map[hash.Hash]bool)
	queue := make([]hash.Hash, 0, len(anchors))
	for _, a := range anchors {
		if !a.IsZero() && !visited[a] {
			visited[a] = true
			queue = append(queue, a)
		}
	}
	loaded := 0
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur == target {
			return true
		}
		if loaded >= admitWalkLimit {
			return false
		}
		loaded++
		v, ok := loadVersion(hctx, cur)
		if !ok {
			continue
		}
		for _, p := range v.Parents {
			if !visited[p] {
				visited[p] = true
				queue = append(queue, p)
			}
		}
	}
	return false
}

// admitResolved is A-67 §1's `resolve` row: the resolved hash is admitted only
// if it is bound at the conflict's original path or at its conflict path, and
// the principal may `get` that path. Anything else — including a hash held in
// the store and bound nowhere the operation names — answers as not held. New
// content is written first (core `put`, which takes the entity), then
// resolved by its hash.
func admitResolved(hctx *handler.HandlerContext, originalPath, conflictPath string, resolved hash.Hash) bool {
	if resolved.IsZero() {
		return false
	}
	for _, p := range []string{originalPath, conflictPath} {
		if bound, ok := hctx.LocationIndex.Get(p); ok && bound == resolved && principalMayGet(hctx, p) {
			return true
		}
	}
	return false
}
