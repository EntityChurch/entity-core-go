package revision

import (
	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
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

// admitVersion is core -L (Amendment 2) at EXTENSION-REVISION, A-67 DRAFT 3
// §1/§2/§3's version rows: a version hash the caller NAMES is admitted only if
//
//   - SUPPLIED: it was carried in this operation (sup), or
//   - READABLE: the principal may read the history of `prefix` (its `get` on
//     the prefix, historyReadable) AND the version is reachable, by parent
//     links, from a reference that history keeps — its head, its branches,
//     its tags, its remote-tracking references (versionAnchors).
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

// historyRefusal is core -L Amendment 5 item 2 at an operation that reads a
// prefix's history, its references or walks from them — log, fetch,
// fetch-diff, diff, find-ancestor, status, and branch and tag list (A-67
// §15.3): a history is
// readable only to a principal whose `get` of the prefix itself passes
// check_caller_path. A version is metadata about the whole prefix, so `get`
// under a subtree does not read it. The refusal is check_caller_path's own,
// 403, decided by the principal's capability alone and never by what the
// store holds. Before it, fetch-diff without a base answered such a caller
// 200 with every leaf withheld — a follower converged to nothing and
// reported a healthy mirror (workbench-go -21-b §3).
func historyRefusal(hctx *handler.HandlerContext, prefix, op string) *handler.Response {
	if historyReadable(hctx, prefix) {
		return nil
	}
	resp, _ := handler.NewErrorResponse(403, "capability_denied",
		op+": reading the history of "+prefix+" needs system/tree get on the prefix itself (core -L Amendment 5 item 2)")
	return resp
}

// principalMayGet is the principal's `system/tree` `get` on path.
func principalMayGet(hctx *handler.HandlerContext, path string) bool {
	if hctx.CallerCapability.ContentHash.IsZero() {
		// The peer's own act reads everything; a dispatch with no principal
		// that is not one reads nothing (core -C Amendment 1).
		return hctx.PeerOwnAct()
	}
	capData, err := capability.DecodeCapability(hctx.CallerCapability)
	if err != nil {
		return false
	}
	frame, err := hctx.CallerGranterFrame()
	if err != nil {
		return false
	}
	return capability.CheckPathPermission("get", path, capData, "system/tree", hctx.LocalPeerID, frame)
}

// versionAnchors is every reference the prefix's history keeps: head,
// branches/*, tags/* and remotes/* (core -L Amendment 2 item 2, as Amendment
// 3 item 1 re-grounds it). A remote-tracking reference counts because the
// operations that write one admitted its trie first: client-mode fetch and
// pull write it only after the trie of every version it reaches was admitted
// (transfer; core -L Amendment 5 item 1), and push
// writes the local head. A direct `put` there is the administrative road
// (core -L Amendment 3 item 3): a grant of `put` over system/revision/{H}/
// administers that history, and carries what the handler can reach from it.
func versionAnchors(hctx *handler.HandlerContext, ph string) []hash.Hash {
	var out []hash.Hash
	if head, ok := hctx.LocationIndex.Get(headPath(ph)); ok {
		out = append(out, head)
	}
	for _, list := range []string{branchListPrefix(ph), tagListPrefix(ph), remoteListPrefix(ph)} {
		for _, e := range hctx.LocationIndex.List(list) {
			out = append(out, e.Hash)
		}
	}
	return out
}

// versionReachable is admitVersion's READABLE arm alone: the principal may
// read prefix's history and v is reachable from one of its references.
func versionReachable(hctx *handler.HandlerContext, prefix, ph string, v hash.Hash) bool {
	return !v.IsZero() && historyReadable(hctx, prefix) && reachableFrom(hctx, versionAnchors(hctx, ph), v)
}

// readableSet is what of a prefix's history the principal may read locally
// (core -L Amendment 3 items 2, 5 and 6), for deciding whether a trie node a
// remote names may be used without receiving it.
//
//   - nodes: every trie node of the trie of a version a reference of the
//     history points at (head, branches, tags, remotes — versionAnchors).
//   - leaves: every leaf of those tries bound at a path the principal may
//     `get` (item 6: readable is per path).
//
// It is deliberately a SUBSET of what the principal may read — only the tries
// the references name, not every ancestor's — so it fails closed: anything
// outside it is fetched, which is the safe default (Amendment 3 item 2), and
// it is the target's trie, which item 5 names for nodes an envelope omits.
// all is true when there is no principal (an in-process call is the peer's
// own act): then every held node may be used.
type readableSet struct {
	all           bool
	nodes, leaves map[hash.Hash]bool
}

func (rs readableSet) admits(h hash.Hash, leaf bool) bool {
	if rs.all {
		return true
	}
	if leaf {
		return rs.leaves[h]
	}
	return rs.nodes[h]
}

// localReadable builds the readableSet of prefix (absolute; ph its hash).
func localReadable(hctx *handler.HandlerContext, prefix, ph string) readableSet {
	if hctx.PeerOwnAct() {
		return readableSet{all: true}
	}
	rs := readableSet{nodes: map[hash.Hash]bool{}, leaves: map[hash.Hash]bool{}}
	if !historyReadable(hctx, prefix) {
		return rs
	}
	roots := map[hash.Hash]bool{}
	for _, a := range versionAnchors(hctx, ph) {
		if v, ok := loadVersion(hctx, a); ok && !v.Root.IsZero() {
			roots[v.Root] = true
		}
	}
	mayGet := map[string]bool{}
	var walk func(h hash.Hash)
	walk = func(h hash.Hash) {
		if h.IsZero() || rs.nodes[h] {
			return
		}
		node, ok := tree.LoadTrieNode(hctx.Store, h)
		if !ok {
			return
		}
		rs.nodes[h] = true
		for _, entry := range node.Data {
			if entry.IsBucket() {
				for _, t := range entry.Bucket {
					path := prefix + t.Key
					ok, seen := mayGet[path]
					if !seen {
						ok = principalMayGet(hctx, path)
						mayGet[path] = ok
					}
					if ok {
						rs.leaves[t.ValueHash] = true
					}
				}
			} else if entry.Link != nil {
				walk(*entry.Link)
			}
		}
	}
	for r := range roots {
		walk(r)
	}
	return rs
}

// admittedBy is the transfer's admission of a trie node or leaf: received
// (supplied) in this operation, or readable locally.
func admittedBy(sup supplied, rs readableSet) func(hash.Hash, bool) bool {
	return func(h hash.Hash, leaf bool) bool {
		if _, ok := sup[h]; ok {
			return true
		}
		return rs.admits(h, leaf)
	}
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

// rootAdmitted is A-67 §12.3's `fetch-entities` row: a caller-named trie
// root is admitted only as the root of a version reachable from a reference
// of prefix's history, which the principal may read. The walk is the one
// admitVersion bounds. There is no SUPPLIED arm here: a root the caller
// carried is a node it built, and every node below it would be read from the
// store by hash (core -L Amendment 3 item 5) — a trie the caller supplied
// whole needs nothing served.
func rootAdmitted(hctx *handler.HandlerContext, prefix, ph string, root hash.Hash) bool {
	if root.IsZero() || !historyReadable(hctx, prefix) {
		return false
	}
	visited := make(map[hash.Hash]bool)
	var queue []hash.Hash
	for _, a := range versionAnchors(hctx, ph) {
		if !a.IsZero() && !visited[a] {
			visited[a] = true
			queue = append(queue, a)
		}
	}
	for loaded := 0; len(queue) > 0 && loaded < admitWalkLimit; loaded++ {
		cur := queue[0]
		queue = queue[1:]
		v, ok := loadVersion(hctx, cur)
		if !ok {
			continue
		}
		if v.Root == root {
			return true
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

// carriedByHash re-keys what a request carried by the hash this peer
// computes from each entity; an entity whose hash does not recompute is not
// carried (A-67 §1: the key is the request's, the hash is the peer's).
func carriedByHash(included map[hash.Hash]entity.Entity) map[hash.Hash]entity.Entity {
	out := make(map[hash.Hash]entity.Entity, len(included))
	for _, e := range included {
		if e.Validate() == nil {
			out[e.ContentHash] = e
		}
	}
	return out
}

// collectCarriedTrie records every node and leaf hash of the trie rooted at
// root, reading nodes ONLY from carried — never from the store.
func collectCarriedTrie(carried map[hash.Hash]entity.Entity, root hash.Hash, out map[hash.Hash]bool) {
	if root.IsZero() || out[root] {
		return
	}
	ent, ok := carried[root]
	if !ok {
		return
	}
	out[root] = true
	node, err := types.SnapshotNodeDataFromEntity(ent)
	if err != nil {
		return
	}
	for _, entry := range node.Data {
		if entry.IsBucket() {
			for _, t := range entry.Bucket {
				out[t.ValueHash] = true
			}
		} else if entry.Link != nil {
			collectCarriedTrie(carried, *entry.Link, out)
		}
	}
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

// pathReader is core -L Amendment 3 item 6 at the RESPONDER: what of a
// trie this peer serves to the principal. A leaf is readable exactly when the
// principal may `get` a path it is bound at in that trie ({prefix}{key}),
// now; a capability for REVISION's own operations decides only whether the
// operation was dispatched.
//
// A trie node is served only to a principal who may read EVERY binding
// beneath it; otherwise it answers as not held (A-67 DRAFT 3 Amendment 2
// §14.1, the "REVISION §9.3; fetch-entities: a mixed node" row; arch -21-r
// G-20d-4). A hash is a read, so a node naming an unreadable binding — its
// key and value hash — discloses it. A HAMT node cannot be filtered (a
// filtered node has a different hash), so a mixed node is withheld whole, and
// a partial reader cannot follow a whole history by transfer: its road is the
// history of a view whose every binding it may read (EXTENSION-TREE §8).
// Readable-per-path (-L Amendment 3 item 6) still holds for the operations
// that answer per path at the holder (log, diff, fetch-diff), not for raw
// node transfer.
//
// all is true when the dispatch is the peer's own act: everything held is
// served.
type pathReader struct {
	hctx   *handler.HandlerContext
	prefix string
	all    bool
	mayGet map[string]bool
	stats  map[hash.Hash]nodeStat
	leaves map[hash.Hash]bool // readable leaf hashes seen
}

// nodeStat is what one node's subtree binds: any readable leaf, any
// unreadable leaf.
type nodeStat struct{ readable, unreadable bool }

func newPathReader(hctx *handler.HandlerContext, prefix string) *pathReader {
	return &pathReader{
		hctx:   hctx,
		prefix: prefix,
		all:    hctx.PeerOwnAct(),
		mayGet: map[string]bool{},
		stats:  map[hash.Hash]nodeStat{},
		leaves: map[hash.Hash]bool{},
	}
}

// mayRead reports (memoized) whether the principal may `get` the binding
// whose key, relative to the prefix, is key — the per-path readability of
// -L Amendment 3 item 6, at every operation that answers per path (fetch,
// fetch-diff, diff, status; A-67 §15.3).
func (r *pathReader) mayRead(key string) bool {
	if r.all {
		return true
	}
	path := r.prefix + key
	ok, seen := r.mayGet[path]
	if !seen {
		ok = principalMayGet(r.hctx, path)
		r.mayGet[path] = ok
	}
	return ok
}

// walk computes (and memoizes, across every root this reader is asked
// about) the stat of the trie node h. A node not held binds nothing here.
func (r *pathReader) walk(h hash.Hash) nodeStat {
	if h.IsZero() {
		return nodeStat{}
	}
	if s, ok := r.stats[h]; ok {
		return s
	}
	var s nodeStat
	node, ok := tree.LoadTrieNode(r.hctx.Store, h)
	if !ok {
		return s
	}
	for _, entry := range node.Data {
		if entry.IsBucket() {
			for _, t := range entry.Bucket {
				if r.mayRead(t.Key) {
					s.readable = true
					r.leaves[t.ValueHash] = true
				} else {
					s.unreadable = true
				}
			}
		} else if entry.Link != nil {
			c := r.walk(*entry.Link)
			s.readable = s.readable || c.readable
			s.unreadable = s.unreadable || c.unreadable
		}
	}
	r.stats[h] = s
	return s
}

// servableNode reports whether the trie node h, a node of a trie this reader
// has walked, may be served.
func (r *pathReader) servableNode(h hash.Hash) bool {
	if r.all {
		return true
	}
	// A-67 §14.1 (G-20d-4): any unreadable binding beneath h withholds h.
	// (It was `readable || !unreadable` — a mixed node was served.)
	return !r.walk(h).unreadable
}

// serves reports whether h — a node or leaf of a trie this reader has
// walked (walk(root) first) — may be served.
func (r *pathReader) serves(h hash.Hash) bool {
	if r.all || r.leaves[h] {
		return true
	}
	if _, isNode := r.stats[h]; isNode {
		return r.servableNode(h)
	}
	return false
}

// InHistory reports whether v is a version of prefix's history (§3.1):
// reachable by parent links from a reference the history keeps (its head,
// branches, tags and remote-tracking references), within admitWalkLimit. It
// asks nothing about who may read it: a handler that serves a past version
// (REPOS Am. 9 §13f.1) has had the caller's grant checked on the path.
func InHistory(hctx *handler.HandlerContext, prefix string, v hash.Hash) bool {
	return !v.IsZero() && reachableFrom(hctx, versionAnchors(hctx, PrefixHash(prefix)), v)
}
