package tree

// Admission of a hash the request names (core -L, entity-core-protocol
// PROPOSAL-POST-0.8.3.33-L-A-HASH-THE-CALLER-NAMES-IS-AUTHORITY-TO-NOTHING;
// its TREE instances are entity-system-architecture
// PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ
// DRAFT 3, §1 and §12.3). An entity reached by a hash the request names is
// admitted only when the caller SUPPLIED it in this operation, or may already
// READ it from an anchor the request names. That the content store holds it
// admits it for no one. An inadmissible hash is answered exactly as a hash not
// held.
//
// Every helper here applies only under a caller capability: a call with no
// caller capability is the peer's own act (checkPathPerm passes it too).

import (
	"strings"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// capScoped reports whether the request carries a caller capability, and so
// whether a hash it names must be admitted before it is used.
func capScoped(hctx *handler.HandlerContext) bool {
	return !hctx.CallerCapability.ContentHash.IsZero()
}

// historyMaxDepth bounds a walk of a prefix's version DAG.
const historyMaxDepth = 1000

// revisionRefs returns every version a prefix's history keeps a reference to:
// its head, its branches and its tags (core -L Amendment 2 item 2; A-67
// DRAFT 3 §12.2 G-20a-4 — the anchor is every reference, not the head alone).
// Remote-tracking references are NOT counted, as in ext/revision admitVersion:
// nothing validates what is written there, so counting them turns a write
// grant into a read (go ROUTING-2026-11-20-b L-1, pending arch's ruling). The layout is EXTENSION-REVISION §3.1's,
// mirrored from ext/revision as revisionHeadPath is.
func revisionRefs(hctx *handler.HandlerContext, prefix string) ([]hash.Hash, error) {
	absPrefix := resolveAbsolutePrefix(prefix, string(hctx.LocalPeerID))
	head := revisionHeadPath(absPrefix)
	base := strings.TrimSuffix(head, "head")
	var refs []hash.Hash
	if h, ok := hctx.LocationIndex.Get(head); ok {
		refs = append(refs, h)
	}
	for _, sub := range []string{"branches/", "tags/"} {
		entries, err := store.ListChecked(hctx.LocationIndex, base+sub)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			refs = append(refs, e.Hash)
		}
	}
	return refs, nil
}

// historyReachesRoot reports whether a version reachable from any reference
// of prefix's history has `root` as its trie root. The walk is bounded; a
// version beyond the bound is not admitted, which fails closed.
func historyReachesRoot(hctx *handler.HandlerContext, prefix string, root hash.Hash) (bool, error) {
	queue, err := revisionRefs(hctx, prefix)
	if err != nil {
		return false, err
	}
	visited := make(map[hash.Hash]bool)
	for depth := 0; depth < historyMaxDepth && len(queue) > 0; depth++ {
		var next []hash.Hash
		for _, vh := range queue {
			if visited[vh] {
				continue
			}
			visited[vh] = true
			ent, ok := hctx.Store.Get(vh)
			if !ok {
				continue
			}
			rev, err := types.RevisionEntryDataFromEntity(ent)
			if err != nil {
				continue
			}
			if rev.Root == root {
				return true, nil
			}
			next = append(next, rev.Parents...)
		}
		queue = next
	}
	return false, nil
}

// callerCurrentRoot is the trie root of the snapshot tree:snapshot of prefix
// would answer this caller now: every binding under prefix the caller may
// `get`, re-rooted (EXTENSION-TREE §6.2).
func callerCurrentRoot(hctx *handler.HandlerContext, prefix string) (hash.Hash, error) {
	qp := store.QualifyPath(string(hctx.LocalPeerID), prefix)
	entries, err := store.ListChecked(hctx.LocationIndex, prefix)
	if err != nil {
		return hash.Hash{}, err
	}
	var bindings []Binding
	for _, e := range entries {
		rel := strings.TrimPrefix(e.Path, qp)
		if rel == "" || !checkPathPerm(hctx, "get", e.Path) {
			continue
		}
		bindings = append(bindings, Binding{Path: rel, Hash: e.Hash})
	}
	return BuildTrie(hctx.Store, bindings)
}

// snapshotReadableAt reports whether the snapshot `snap` is readable from the
// anchor `prefix` (A-67 DRAFT 3 §12.3, the TREE diff row, which merge `source`
// uses with source_prefix as its prefix): the caller may `get` under prefix,
// and the snapshot is the prefix's current snapshot for this caller or the
// snapshot of a version reachable from a reference of its history. A request
// that names no prefix has no anchor and admits by supplied only.
func snapshotReadableAt(hctx *handler.HandlerContext, prefix string, snap types.SnapshotData) (bool, error) {
	if prefix == "" || !validatePrefix(prefix) || !checkPathPerm(hctx, "get", prefix) {
		return false, nil
	}
	cur, err := callerCurrentRoot(hctx, prefix)
	if err != nil {
		return false, err
	}
	if cur == snap.Root {
		return true, nil
	}
	return historyReachesRoot(hctx, prefix, snap.Root)
}

// suppliedEntity looks a hash up among the entities this operation carried:
// the merge's source_envelope, then the request's included map. Both are
// keyed by the hash the peer computed (entity.VerifyIncludedKeyBinding at
// each boundary), never by a key the caller chose.
func suppliedEntity(h hash.Hash, maps ...map[hash.Hash]entity.Entity) (entity.Entity, bool) {
	for _, m := range maps {
		if e, ok := m[h]; ok {
			return e, true
		}
	}
	return entity.Entity{}, false
}

// collectReachableFrom is CollectReachableHashes over a caller-chosen getter,
// so a walk from a root admitted by supplied alone reads only what was
// supplied, never a node the peer holds for someone else.
func collectReachableFrom(get func(hash.Hash) (entity.Entity, bool), nodeHash hash.Hash, collected map[hash.Hash]bool) {
	if collected[nodeHash] {
		return
	}
	collected[nodeHash] = true
	ent, ok := get(nodeHash)
	if !ok {
		return
	}
	node, err := types.SnapshotNodeDataFromEntity(ent)
	if err != nil {
		return
	}
	for _, entry := range node.Data {
		if entry.IsBucket() {
			for _, t := range entry.Bucket {
				collected[t.ValueHash] = true
			}
		} else {
			collectReachableFrom(get, *entry.Link, collected)
		}
	}
}
