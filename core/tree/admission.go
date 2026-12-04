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
	"errors"
	"strings"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// capScoped reports whether the request is at a principal's request, and so
// whether a hash it names must be admitted before it is used. Only the peer's
// own act is unscoped (core -C Amendment 1), never a merely absent capability.
func capScoped(hctx *handler.HandlerContext) bool {
	return !hctx.PeerOwnAct()
}

// historyMaxDepth bounds a walk of a prefix's version DAG.
const historyMaxDepth = 1000

// revisionRefs returns every version a prefix's history keeps a reference to:
// its head, its branches, its tags and its remote-tracking references (core
// -L Amendment 2 item 2; A-67 DRAFT 3 §12.2 G-20a-4 — the anchor is every
// reference, not the head alone). A remote-tracking reference counts as in
// ext/revision versionAnchors: client-mode fetch and pull write it only
// after the version's whole trie was received, and a direct `put` there is
// the administrative road (core -L Amendment 3 items 1-3). REVISION and TREE
// read the same anchor set. The layout is EXTENSION-REVISION §3.1's,
// mirrored from ext/revision as revisionHeadPath is.
func revisionRefs(hctx *handler.HandlerContext, prefix string) ([]hash.Hash, error) {
	absPrefix := resolveAbsolutePrefix(prefix, string(hctx.LocalPeerID))
	head := revisionHeadPath(absPrefix)
	base := strings.TrimSuffix(head, "head")
	var refs []hash.Hash
	if h, ok := hctx.LocationIndex.Get(head); ok {
		refs = append(refs, h)
	}
	for _, sub := range []string{"branches/", "tags/", "remotes/"} {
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
//
// Its only caller is extract `since`, which A-67 DRAFT 3 Amendment 1 §13.2
// moved to the placeholder with this same layering (TREE reading REVISION
// state). diff and merge `source` no longer call it (§13.1).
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

// callerCurrentTrie builds the trie of the snapshot tree:snapshot of prefix
// would answer this caller now — every binding under prefix the caller may
// `get`, re-rooted (EXTENSION-TREE §6.2) — into a scratch store, and returns
// its root and that store. The scratch store holds exactly the nodes of a
// trie the caller reads, so its Get is the *readable* node set of core -L
// Amendment 3 item 5. Building into scratch persists nothing: an admission
// question never writes to the peer's store.
func callerCurrentTrie(hctx *handler.HandlerContext, prefix string) (hash.Hash, store.ContentStore, error) {
	qp := store.QualifyPath(string(hctx.LocalPeerID), prefix)
	entries, err := store.ListChecked(hctx.LocationIndex, prefix)
	if err != nil {
		return hash.Hash{}, nil, err
	}
	var bindings []Binding
	for _, e := range entries {
		rel := strings.TrimPrefix(e.Path, qp)
		if rel == "" || !checkPathPerm(hctx, "get", e.Path) {
			continue
		}
		bindings = append(bindings, Binding{Path: rel, Hash: e.Hash})
	}
	scratch := store.NewMemoryContentStore()
	root, err := BuildTrie(scratch, bindings)
	if err != nil {
		return hash.Hash{}, nil, err
	}
	return root, scratch, nil
}

// anchorTrie is the trie a caller reads now at one prefix the request names,
// computed at most once per operation.
//
// As a snapshot ANCHOR (A-67 DRAFT 3 Amendment 1 §13.1, the TREE §4.2 diff
// row, which merge `source` uses with source_prefix as its prefix) the prefix
// must be named, well-formed, and one the caller may `get` under; `current`
// then admits exactly one snapshot — the one tree:snapshot of prefix answers
// this caller now. Nothing else is admitted through it. The arm that admitted
// the snapshot of a version reachable from a reference of the prefix's
// history is withdrawn (§13.1): it made TREE's admission read REVISION's
// state, and no peer can tell an old root of this prefix from a root of any
// other. A non-current snapshot named by hash alone answers as one not held.
// A request that names no prefix has no anchor and admits by supplied only.
//
// As a READABLE node source (core -L Amendment 3 item 5) its nodes are the
// nodes of a trie the caller reads. For a merge's target (`target`), every
// binding in it already passed the caller's `get`, so no prefix-level check
// is asked and the empty prefix (the whole tree) is allowed.
type anchorTrie struct {
	hctx      *handler.HandlerContext
	prefix    string
	asAnchor  bool
	done      bool
	available bool
	root      hash.Hash
	nodes     store.ContentStore
	err       error
}

func snapshotAnchor(hctx *handler.HandlerContext, prefix string) *anchorTrie {
	return &anchorTrie{hctx: hctx, prefix: prefix, asAnchor: true}
}

func targetTrie(hctx *handler.HandlerContext, prefix string) *anchorTrie {
	return &anchorTrie{hctx: hctx, prefix: prefix}
}

func (a *anchorTrie) load() error {
	if a.done {
		return a.err
	}
	a.done = true
	if a.asAnchor && (a.prefix == "" || !validatePrefix(a.prefix) || !checkPathPerm(a.hctx, "get", a.prefix)) {
		return nil
	}
	a.root, a.nodes, a.err = callerCurrentTrie(a.hctx, a.prefix)
	a.available = a.err == nil
	return a.err
}

// current reports whether `named` is the hash of the snapshot entity this
// caller's tree:snapshot of the anchor prefix answers now.
func (a *anchorTrie) current(named hash.Hash) (types.SnapshotData, bool, error) {
	if err := a.load(); err != nil || !a.available {
		return types.SnapshotData{}, false, err
	}
	snap := types.SnapshotData{Root: a.root}
	ent, err := snap.ToEntity()
	if err != nil {
		return types.SnapshotData{}, false, err
	}
	return snap, ent.ContentHash == named, nil
}

// readable is the lazy node source for admittedNodes.
func (a *anchorTrie) readable() (store.ContentStore, error) {
	if err := a.load(); err != nil || !a.available {
		return nil, err
	}
	return a.nodes, nil
}

// suppliedSnapshot resolves a snapshot hash among the entities this operation
// carried, never from the store.
func suppliedSnapshot(h hash.Hash, maps ...map[hash.Hash]entity.Entity) (types.SnapshotData, bool) {
	ent, ok := suppliedEntity(h, maps...)
	if !ok || ent.Type != types.TypeTreeSnapshot {
		return types.SnapshotData{}, false
	}
	snap, err := types.SnapshotDataFromEntity(ent)
	if err != nil {
		return types.SnapshotData{}, false
	}
	return snap, true
}

// admittedNodes is the content store a trie walk reads under a caller
// capability (core -L Amendment 3 item 5): a node resolves only if it was
// SUPPLIED in this operation or is READABLE — a node of a trie the caller
// reads at an anchor the request names. Everything else does not resolve, so
// a node held for someone else and a node not held at all are the same miss,
// at the same step, by construction: there is one code path for both.
//
// It is read-only. A lazy readable source is computed once, on the first
// miss; its error is kept and must be checked with Err after the walk.
type admittedNodes struct {
	supplied []map[hash.Hash]entity.Entity
	readable []store.ContentStore
	lazy     []func() (store.ContentStore, error)
	err      error
}

func (a *admittedNodes) Get(h hash.Hash) (entity.Entity, bool) {
	if e, ok := suppliedEntity(h, a.supplied...); ok {
		return e, true
	}
	for {
		for _, r := range a.readable {
			if e, ok := r.Get(h); ok {
				return e, true
			}
		}
		if len(a.lazy) == 0 || a.err != nil {
			return entity.Entity{}, false
		}
		next := a.lazy[0]
		a.lazy = a.lazy[1:]
		cs, err := next()
		if err != nil {
			a.err = err
			return entity.Entity{}, false
		}
		if cs != nil {
			a.readable = append(a.readable, cs)
		}
	}
}

func (a *admittedNodes) Has(h hash.Hash) bool { _, ok := a.Get(h); return ok }

func (a *admittedNodes) Put(entity.Entity) (hash.Hash, error) {
	return hash.Hash{}, errReadOnlyAdmission
}

func (a *admittedNodes) Remove(hash.Hash) bool { return false }
func (a *admittedNodes) Len() int              { return 0 }

// Err is the first error a lazy readable source returned.
func (a *admittedNodes) Err() error { return a.err }

var errReadOnlyAdmission = errors.New("tree: the admitted-node view is read-only")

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
