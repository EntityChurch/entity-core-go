package tree

import (
	"log"
	"strings"
	"sync"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// trackingConfigPrefix is where tracking-config entities live.
const trackingConfigPrefix = "system/tree/tracking-config/"

// RootStoragePath is EXTENSION-TREE §3.4.1's storage path for a tracked
// prefix, keyed by the ABSOLUTE prefix (REVISION 3.17 DRAFT 3 H-5 rule 3):
// resolve to absolute, strip the leading and trailing "/" (the canonical form
// P, which is normalize_prefix_key), then system/tree/root/P — or
// system/tree/root for "/". Keying the prefix as written put a peer-relative
// {X}/data/ and an absolute /{X}/data/ at one path (cut B B-4).
func RootStoragePath(prefix, localPeerID string) string {
	abs := prefix
	if !strings.HasPrefix(abs, "/") {
		abs = store.QualifyPath(localPeerID, abs)
	}
	if p := strings.Trim(abs, "/"); p != "" {
		return rootStoragePrefix + p
	}
	return strings.TrimSuffix(rootStoragePrefix, "/")
}

// ValidTrackingPrefix is §3.4.1a's prefix rule: "/" or a non-empty path
// ending with "/". The empty string is not a prefix.
func ValidTrackingPrefix(prefix string) bool {
	return strings.HasSuffix(prefix, "/")
}

// IsRootStoragePath is §3.4.1a's self-guard set, H-5 rule 5: system/tree/root
// itself (the "/" root) and every path under it.
func IsRootStoragePath(bare string) bool {
	return bare == strings.TrimSuffix(rootStoragePrefix, "/") || strings.HasPrefix(bare, rootStoragePrefix)
}

// rootStoragePrefix is where the current tracked root is written per prefix.
// Per EXTENSION-TREE v3.8 §3.4.1 the root is stored at system/tree/root/{prefix}.
const rootStoragePrefix = "system/tree/root/"

// RootTracker is a position-6 emit consumer (SYSTEM-COMPOSITION §2.2 /
// EXTENSION-TREE v3.8 §3.4.1a) that maintains an incremental trie root at
// system/tree/root/{prefix} for each enabled tracking-config.
//
// Register via peer.WithNamedSyncHook("tree/root-tracker", tracker.OnTreeChange)
// after history and before subscription. Call Load() after peer construction
// to initialize the config cache and perform the initial build for each
// enabled prefix.
type RootTracker struct {
	cs          store.ContentStore
	li          store.LocationIndex
	localPeerID string
	debugLog    *log.Logger

	mu       sync.RWMutex
	tracked  map[string]bool // prefix -> enabled
	bgCtx    *store.MutationContext
	identity hash.Hash

	// rebuildMu serializes rebuilds per-prefix. Without this, concurrent
	// rebuilds for the same prefix can race: each lists the live tree
	// independently and writes its trie root via li.Set without
	// coordination. The slower rebuild can land its trie LAST, overwriting
	// the faster (newer) rebuild's trie. Result: tracker.Root reflects a
	// stale snapshot of the live tree. AutoVersioner then emits a version
	// with that stale root. When that version becomes a "remote" in a
	// downstream 3-way merge, the missing paths get classified as "remote
	// deleted them" and trieMergeBindings adds them to the deletions list
	// — cascading data loss.
	// See the workbench F10 part-5 residual review.
	rebuildMu   sync.Mutex
	prefixLocks map[string]*sync.Mutex

	// pending counts in-flight async incremental applies per prefix (the
	// applyEventWithDepth contention path spawns a goroutine and returns
	// before the apply lands). Guarded by rebuildMu. While pending[prefix] > 0
	// the cached root at system/tree/root/{prefix} may lag the live index, so
	// CurrentRoot computes the authoritative root directly. See CurrentRoot.
	pending map[string]int

	// written is the root this tracker last wrote for each prefix — the only
	// value it builds on, reports, or lets a publisher sign. The binding at
	// system/tree/root/{prefix} is a tree path like any other: a principal
	// holding put over it can bind a node of its own choosing there, and until
	// 2026-11-24 the tracker took that node as the base of its next
	// incremental root and the publisher signed it, so whatever hashes the
	// node named entered the signed root and the served closure (arch -24-a
	// §2.4, the reverse write's shape). Keyed by the root's storage path, not
	// the prefix as written: a peer-relative and an absolute spelling of one
	// prefix share a path (RootStoragePath), and either one's write is this
	// tracker's. Guarded by mu.
	written map[string]hash.Hash

	// own is the road every root write and removal takes: the tree handler's
	// own code, judged against its grant (core -C Am. 8 §14). TREE §3.4's
	// structural summary consumer is a hook on every write, so the tracker is
	// that handler's code (binding-admits §23.6; arch -11-o §1.1), and its
	// grant declares put on system/tree/root/* (Manifest). Until 2026-12-11
	// it wrote through the index unjudged and only named the grant in its
	// MutationContext. Guarded by mu; built by ownIndex.
	own *handler.OwnCode
}

// NewRootTracker creates a tracker that will read/write through the given
// content store. The LocationIndex must be set via SetLocationIndex after peer
// construction (same pattern as the history recorder).
func NewRootTracker(cs store.ContentStore, localPeerID string, debugLog *log.Logger) *RootTracker {
	return &RootTracker{
		cs:          cs,
		localPeerID: localPeerID,
		debugLog:    debugLog,
		tracked:     make(map[string]bool),
		prefixLocks: make(map[string]*sync.Mutex),
		pending:     make(map[string]int),
		written:     make(map[string]hash.Hash),
	}
}

// lockForPrefix returns a mutex unique to the given prefix, allocating on
// demand. Rebuilds serialize on this mutex so a rebuild's list-then-write
// is atomic relative to other rebuilds for the same prefix.
func (t *RootTracker) lockForPrefix(prefix string) *sync.Mutex {
	t.rebuildMu.Lock()
	defer t.rebuildMu.Unlock()
	mu, ok := t.prefixLocks[prefix]
	if !ok {
		mu = &sync.Mutex{}
		t.prefixLocks[prefix] = mu
	}
	return mu
}

// SetLocalPeerID updates the local peer ID and identity hash used for
// MutationContext on root writes. Must be called before Load().
func (t *RootTracker) SetLocalPeerID(id string, identityHash hash.Hash) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.localPeerID = id
	t.identity = identityHash
	t.own = nil
}

// SetLocationIndex sets the location index used for reads and root writes.
// Must be called after peer construction so the tracker uses the same
// NamespacedIndex that emits events.
func (t *RootTracker) SetLocationIndex(li store.LocationIndex) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.li = li
	t.own = nil
}

// ownIndex is the index the tracker writes through: li, with every write
// judged against the tree handler's grant (own). A write the grant does not
// cover is refused and nothing is written.
func (t *RootTracker) ownIndex() store.LocationIndex {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.li == nil {
		return nil
	}
	if t.own == nil {
		t.own = handler.NewOwnCode(t.cs, t.li, crypto.PeerID(t.localPeerID), t.identity, handlerPattern)
	}
	return t.own.Index()
}

// Load scans existing tracking-config entities and performs an initial root
// build for every enabled prefix. Call after SetLocationIndex.
func (t *RootTracker) Load() {
	t.mu.Lock()
	if t.li == nil {
		t.mu.Unlock()
		return
	}

	t.tracked = make(map[string]bool)
	t.reloadConfigsLocked()

	// Cache a MutationContext for our own writes.
	var capHash hash.Hash
	if gh, ok := t.li.Get("system/capability/grants/system/tree"); ok {
		capHash = gh
	}
	t.bgCtx = &store.MutationContext{
		AuthorHash:     t.identity,
		CapabilityHash: capHash,
		HandlerPattern: "system/tree",
		Operation:      "track",
	}

	prefixes := make([]string, 0, len(t.tracked))
	for p, enabled := range t.tracked {
		if enabled {
			prefixes = append(prefixes, p)
		}
	}
	t.mu.Unlock()

	for _, p := range prefixes {
		t.rebuild(p)
	}
	t.debugf("loaded %d tracking configs", len(prefixes))
}

// OnTreeChange is the sync-hook entry point. Returns nil (success) — root
// tracking never intentionally halts the cascade.
func (t *RootTracker) OnTreeChange(evt store.TreeChangeEvent) *store.ConsumerResult {
	if t.isSelfPath(evt.Path) {
		// A binding at a tracked root path that this tracker did not write is
		// repaired at once: the root is rebuilt from the live tree and written
		// over it, so the foreign node is never read as the tracked root.
		//
		// Off this goroutine: the event may fire inside a write that holds a
		// prefix lock, and a rebuild here would wait on it.
		if prefix, ok := t.foreignRootWrite(evt); ok {
			t.debugf("tracked root %s: a binding this tracker did not write (%s) is replaced by a rebuild", prefix, evt.Hash)
			var depth uint64
			if evt.Context != nil && evt.Context.CascadeDepth != nil {
				depth = *evt.Context.CascadeDepth
			}
			go t.rebuildWithDepth(prefix, depth)
		}
		return nil
	}

	// Break feedback loops from consumers that write inside our tracked
	// prefix: history records every write under system/history/, and the
	// publisher binds system/peer/published-root and its signature under
	// system/signature/, so summarizing them would make each write fire the
	// next.
	//
	// The rule is a PATH rule (summaryExcludes), read by the full build too,
	// so the root this tracker maintains event by event is the root a
	// rebuild makes (§3.4.1 "Rebuild-wins on divergence"). It was a tag rule
	// until 2026-12-14: a full build cannot see a writer's tag, so a rebuild
	// put history's head pointers into the trie, and every later move of a
	// head left the signed root binding a value the tree no longer held.
	if _, bare := store.SplitNamespace(evt.Path); summaryExcludes(t.cs, bare, evt.Hash) {
		return nil
	}

	if t.isConfigPath(evt.Path) {
		// A config is a binding under its prefix like any other: reload the
		// tracked set, then summarize it where it falls under one.
		t.handleConfigChange()
	}

	// Find tracked prefixes that contain this path, rebuild each.
	t.mu.RLock()
	var affected []string
	for prefix, enabled := range t.tracked {
		if !enabled {
			continue
		}
		if t.pathUnderPrefix(evt.Path, prefix) {
			affected = append(affected, prefix)
		}
	}
	t.mu.RUnlock()

	var parentDepth uint64
	if evt.Context != nil && evt.Context.CascadeDepth != nil {
		parentDepth = *evt.Context.CascadeDepth
	}
	for _, prefix := range affected {
		t.applyEventWithDepth(prefix, evt, parentDepth)
	}
	return nil
}

// handleConfigChange reloads the config cache and triggers initial builds for
// any newly-enabled prefixes.
func (t *RootTracker) handleConfigChange() {
	t.mu.Lock()
	prev := t.tracked
	t.tracked = make(map[string]bool)
	t.reloadConfigsLocked()
	// Determine which prefixes went from disabled/absent to enabled — those
	// need an initial O(N) build. Disabled prefixes retain a stale root; the
	// spec says the root SHOULD be removed. We do so by writing a tombstone
	// (empty trie) and then removing the binding.
	toBuild := make([]string, 0)
	toClear := make([]string, 0)
	for p, enabled := range t.tracked {
		if enabled && !prev[p] {
			toBuild = append(toBuild, p)
		}
	}
	for p, wasEnabled := range prev {
		if wasEnabled && !t.tracked[p] {
			toClear = append(toClear, p)
		}
	}
	t.mu.Unlock()

	for _, p := range toBuild {
		t.rebuild(p)
	}
	for _, p := range toClear {
		t.clear(p)
	}
}

// reloadConfigsLocked rescans tracking-config entities. Caller must hold t.mu.
func (t *RootTracker) reloadConfigsLocked() {
	if t.li == nil {
		return
	}
	qualifiedPrefix := store.QualifyPath(t.localPeerID, trackingConfigPrefix)
	entries := t.li.List(qualifiedPrefix)
	for _, e := range entries {
		ent, ok := t.cs.Get(e.Hash)
		if !ok {
			continue
		}
		if ent.Type != types.TypeTreeTrackingConfig {
			continue
		}
		var cfg types.TrackingConfigData
		if err := ecf.Decode(ent.Data, &cfg); err != nil {
			continue
		}
		// §3.4.1a: "/" or a non-empty path ending with "/". A config written
		// past the put-time refusal (a sync, a raw store) is not tracked:
		// /{p} and /{p}/ would name one root (H-5 rule 4).
		if !ValidTrackingPrefix(cfg.Prefix) {
			continue
		}
		t.tracked[cfg.Prefix] = cfg.Enabled
	}
}

// rebuild recomputes the trie root for a prefix and writes it to
// system/tree/root/{prefix}. Uses the background mutation context.
func (t *RootTracker) rebuild(prefix string) {
	t.rebuildWithDepth(prefix, 0)
}

// applyEventWithDepth applies a single tree-change event incrementally to
// the tracked root for prefix (EXTENSION-TREE v3.15 §3.4.2). When no
// current root exists yet (first event for a freshly-enabled prefix), or
// when the relative path can't be derived, falls back to a full
// O(N) rebuild — that's the spec-compliant slow path, used only when the
// fast path can't be taken.
//
// OP-1 hot-path. Replaces the prior unconditional O(N) BuildTrieForPrefix
// on every event, which was the 109× cliff workbench-go pinned in Stage 6.
func (t *RootTracker) applyEventWithDepth(prefix string, evt store.TreeChangeEvent, parentDepth uint64) {
	prefixMu := t.lockForPrefix(prefix)
	// TryLock + async-on-contention. The synchronous cascade path can re-enter
	// the same prefix's tracker from the same goroutine: a tracked tree-root
	// write fans out to downstream sync hooks (history.Recorder is the canonical
	// case), one of those hooks issues its own li.Set inside the same cascade,
	// the new write lands under our tracked prefix, and runCascade routes the
	// event back here while the outer rebuildWithDepth still holds prefixMu.
	// Same-goroutine reentry on a sync.Mutex deadlocks; the publisher already
	// uses async-spawn for the same reason (663169c). Other-goroutine contention
	// also routes through this path — the spawn queues behind the holder and
	// runs once it releases, preserving per-prefix serialization. Common (no
	// contention) path stays synchronous.
	if !prefixMu.TryLock() {
		// Deferred apply: mark it pending so CurrentRoot knows the cached
		// root may lag until this goroutine lands. Decrement after the apply.
		t.rebuildMu.Lock()
		t.pending[prefix]++
		t.rebuildMu.Unlock()
		go func() {
			t.applyEventLocked(prefix, evt, parentDepth, prefixMu)
			t.rebuildMu.Lock()
			t.pending[prefix]--
			t.rebuildMu.Unlock()
		}()
		return
	}
	defer prefixMu.Unlock()
	t.applyEventBody(prefix, evt, parentDepth)
}

// applyEventLocked is the async path used when the prefix mutex is contended.
// It acquires the mutex (queueing behind the current holder) then runs the
// event body, same shape as the synchronous path.
func (t *RootTracker) applyEventLocked(prefix string, evt store.TreeChangeEvent, parentDepth uint64, prefixMu sync.Locker) {
	prefixMu.Lock()
	defer prefixMu.Unlock()
	t.applyEventBody(prefix, evt, parentDepth)
}

// applyEventBody is the event-application body. Caller must hold prefixMu.
func (t *RootTracker) applyEventBody(prefix string, evt store.TreeChangeEvent, parentDepth uint64) {
	t.mu.RLock()
	li := t.li
	pid := t.localPeerID
	ctx := t.bgCtx
	t.mu.RUnlock()
	if li == nil {
		return
	}

	// Resolve qualified prefix for relative-path computation. Same shape
	// as BuildTrieForPrefix so absolute vs peer-relative configs land in
	// the same coordinate space.
	var qualifiedPrefix string
	if strings.HasPrefix(prefix, "/") {
		qualifiedPrefix = prefix
	} else {
		qualifiedPrefix = store.QualifyPath(pid, prefix)
	}

	rootPath := RootStoragePath(prefix, pid)
	currentRoot, hasRoot := li.Get(rootPath)
	t.mu.RLock()
	own, hasOwn := t.written[rootPath]
	t.mu.RUnlock()

	if !hasRoot || !hasOwn || currentRoot != own {
		// No root yet, or none this tracker wrote, or a binding it did not
		// write: nothing to update incrementally. A full build from the live
		// tree establishes the root, and replaces a foreign one rather than
		// building on it.
		t.rebuildLocked(prefix, parentDepth, li, ctx)
		return
	}

	if !strings.HasPrefix(evt.Path, qualifiedPrefix) {
		// Defensive: pathUnderPrefix already screened this, but if a
		// caller routes an off-prefix event here we don't want to
		// produce a garbage incremental root. Drop with a debug log.
		t.debugf("applyEvent %s: off-prefix path %q (qualified %q) — skipping",
			prefix, evt.Path, qualifiedPrefix)
		return
	}
	relPath := strings.TrimPrefix(evt.Path, qualifiedPrefix)

	var (
		newRoot hash.Hash
		err     error
	)
	switch evt.ChangeType {
	case store.ChangeDeleted:
		newRoot, err = TrieRemove(t.cs, currentRoot, relPath)
	default:
		// Created / Modified both bind relPath → evt.Hash.
		newRoot, err = TriePut(t.cs, currentRoot, relPath, evt.Hash)
	}
	if err != nil {
		// Incremental update failed — fall back to a full rebuild so
		// the tracked root stays consistent with the live tree.
		t.debugf("applyEvent %s: incremental failed (%v); falling back to full rebuild", prefix, err)
		t.rebuildLocked(prefix, parentDepth, li, ctx)
		return
	}

	// No-op (TrieRemove on absent path, TriePut with same value): skip
	// the write so we don't burn an emit on an idempotent root update.
	if newRoot == currentRoot {
		return
	}

	t.writeRoot(li, ctx, rootPath, newRoot, parentDepth, prefix)
}

// rebuildLocked is rebuildWithDepth's body once the per-prefix lock + the
// (li, ctx) snapshot are held by the caller. Extracted so applyEventWithDepth
// can chain into a full rebuild without double-locking the per-prefix mutex.
func (t *RootTracker) rebuildLocked(prefix string, parentDepth uint64, li store.LocationIndex, ctx *store.MutationContext) {
	t.mu.RLock()
	pid := t.localPeerID
	t.mu.RUnlock()
	root, err := BuildTrieForPrefix(t.cs, li, crypto.PeerID(pid), prefix)
	if err != nil {
		t.debugf("rebuild %s: %v", prefix, err)
		return
	}
	rootPath := RootStoragePath(prefix, pid)
	t.writeRoot(li, ctx, rootPath, root, parentDepth, prefix)
}

// writeRoot persists the new tracked root with the appropriate mutation
// context (cascade-depth incremented from parentDepth).
func (t *RootTracker) writeRoot(li store.LocationIndex, ctx *store.MutationContext, rootPath string, root hash.Hash, parentDepth uint64, prefix string) {
	// Recorded before the write, because the write's sync hooks (the
	// publisher, this tracker's own self-path guard) fire inside it and ask
	// whether the tracker wrote this root.
	t.mu.Lock()
	prev, hadPrev := t.written[rootPath]
	t.written[rootPath] = root
	t.mu.Unlock()
	var setErr error
	if own := t.ownIndex(); own != nil {
		li = own
	}
	if cw, ok := li.(store.ContextualWriter); ok && ctx != nil {
		nestedDepth := parentDepth + 1
		nestedCtx := *ctx
		nestedCtx.CascadeDepth = &nestedDepth
		_, setErr = cw.SetWithContext(rootPath, root, &nestedCtx)
	} else {
		setErr = li.Set(rootPath, root)
	}
	if setErr != nil {
		// Background trie-root maintenance can't fail an in-flight
		// operation — but we must not swallow the error. Log loudly so
		// the operator sees that tracked-root state is now inconsistent
		// with the live tree.
		t.debugf("tracked root %s write failed: %v", prefix, setErr)
		t.mu.Lock()
		if hadPrev {
			t.written[rootPath] = prev
		} else {
			delete(t.written, rootPath)
		}
		t.mu.Unlock()
		return
	}
	t.debugf("tracked root %s = %s", prefix, root.String())
}

// rebuildWithDepth recomputes the trie root, incrementing cascade depth for
// the nested write so depth enforcement works end-to-end.
//
// Serialized per-prefix via lockForPrefix(prefix). Without serialization,
// concurrent rebuilds for the same prefix race: each does an independent
// list+build+Set, and the slower rebuild's stale trie can land last,
// overwriting a newer rebuild's trie. AutoVersioner then reads that stale
// tracker.Root and emits versions whose tries are behind the live tree.
//
// Used by Load() (startup) and handleConfigChange() (newly-enabled
// prefix). Steady-state event updates take applyEventWithDepth (OP-1).
func (t *RootTracker) rebuildWithDepth(prefix string, parentDepth uint64) {
	prefixMu := t.lockForPrefix(prefix)
	prefixMu.Lock()
	defer prefixMu.Unlock()

	t.mu.RLock()
	li := t.li
	ctx := t.bgCtx
	t.mu.RUnlock()
	if li == nil {
		return
	}
	t.rebuildLocked(prefix, parentDepth, li, ctx)
}

// clear removes the tracked-root binding for a prefix.
func (t *RootTracker) clear(prefix string) {
	t.mu.RLock()
	li, pid := t.li, t.localPeerID
	t.mu.RUnlock()
	if li == nil {
		return
	}
	t.mu.Lock()
	delete(t.written, RootStoragePath(prefix, pid))
	t.mu.Unlock()
	if own := t.ownIndex(); own != nil {
		li = own
	}
	if _, _, err := li.Remove(RootStoragePath(prefix, pid)); err != nil {
		t.debugf("tracked root %s removal failed: %v", prefix, err)
	}
}

// Root returns the current tracked trie root for a prefix, if enabled and
// built. Consumers (e.g., the snapshot op) use this for O(1) lookup.
//
// It is the root this tracker wrote, and only while that is still what the
// root path binds: a binding the tracker did not write is never reported as
// the tracked root (see written).
func (t *RootTracker) Root(prefix string) (hash.Hash, bool) {
	t.mu.RLock()
	li, pid := t.li, t.localPeerID
	enabled := t.tracked[prefix]
	own, hasOwn := t.written[RootStoragePath(prefix, pid)]
	t.mu.RUnlock()
	if li == nil || !enabled || !hasOwn {
		return hash.Hash{}, false
	}
	bound, ok := li.Get(RootStoragePath(prefix, pid))
	if !ok || bound != own {
		return hash.Hash{}, false
	}
	return own, true
}

// Wrote reports whether root is the root this tracker last wrote for prefix:
// what a consumer that signs or serves a tracked root asks of the value a
// tree-change event carries, since anyone holding put over the root path can
// bind one there.
func (t *RootTracker) Wrote(prefix string, root hash.Hash) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	own, ok := t.written[RootStoragePath(prefix, t.localPeerID)]
	return ok && !root.IsZero() && own == root
}

// foreignRootWrite is the tracked prefix whose root path evt binds, when the
// value is not one this tracker wrote.
func (t *RootTracker) foreignRootWrite(evt store.TreeChangeEvent) (string, bool) {
	if evt.ChangeType == store.ChangeDeleted {
		return "", false
	}
	_, bare := store.SplitNamespace(evt.Path)
	t.mu.RLock()
	defer t.mu.RUnlock()
	if own, ok := t.written[bare]; ok && own == evt.Hash {
		return "", false
	}
	for prefix, enabled := range t.tracked {
		if enabled && RootStoragePath(prefix, t.localPeerID) == bare {
			return prefix, true
		}
	}
	return "", false
}

// CurrentRoot returns the tracked root for prefix, guaranteed to reflect every
// write whose sync-hook has already fired — including writes whose incremental
// apply was deferred to a goroutine under lock contention (the async path in
// applyEventWithDepth). While such an apply is in flight the cached root at
// system/tree/root/{prefix} lags the live index, so the authoritative root is
// recomputed from the live index directly. With nothing pending (the common,
// uncontended case) the cached root is already current and returned as-is (O(1)).
//
// The AutoVersioner MUST read through this rather than Root(): a version built
// from a lagging root both fails to capture the triggering write (the terminal
// last-burst-write loss) and marks concurrently-written paths as deleted when
// the version later participates in a 3-way merge. The live index is the source
// of truth and grows monotonically during a write burst, so a root computed
// from it can never regress.
func (t *RootTracker) CurrentRoot(prefix string) (hash.Hash, bool) {
	t.rebuildMu.Lock()
	pending := t.pending[prefix] > 0
	t.rebuildMu.Unlock()
	if !pending {
		return t.Root(prefix)
	}

	t.mu.RLock()
	li := t.li
	pid := t.localPeerID
	enabled := t.tracked[prefix]
	t.mu.RUnlock()
	if li == nil || !enabled {
		return t.Root(prefix)
	}
	root, err := BuildTrieForPrefix(t.cs, li, crypto.PeerID(pid), prefix)
	if err != nil {
		// Fall back to the cached root on build error rather than fabricate one.
		return t.Root(prefix)
	}
	return root, true
}

// isSelfPath guards against recursion: we never react to writes of our own
// root output (system/tree/root/*).
func (t *RootTracker) isSelfPath(path string) bool {
	_, bare := store.SplitNamespace(path)
	return IsRootStoragePath(bare)
}

// summaryExcludes reports whether a binding is outside every tracked root.
// Both roads read it: the incremental update (OnTreeChange) and the full
// build (BuildTrieForPrefixFormat), so they agree by construction.
//
//   - system/tree/root and under: the self-guard (EXTENSION-TREE §3.4.1a).
//   - system/history/: history DESCRIBES the tree. Every write moves a head
//     there, so a root that summarized it would move again on each record of
//     its own move (the tracked root is itself under system/).
//   - system/peer/published-root, and the publisher's signature over it: a
//     root cannot contain the entity that signs it, so summarizing either
//     makes each publish trigger the next.
//
// A signature over anything else is content, and is summarized. bare is the
// path with its namespace split off; h is the bound hash (a deletion's may
// not resolve, and then only the path decides).
func summaryExcludes(cs store.ContentStore, bare string, h hash.Hash) bool {
	switch {
	case IsRootStoragePath(bare),
		strings.HasPrefix(bare, historyPrefix),
		bare == types.PublishedRootStoragePath():
		return true
	case strings.HasPrefix(bare, signaturePrefix):
		return isPublishedRootSignature(cs, h)
	}
	return false
}

const (
	historyPrefix   = "system/history/"
	signaturePrefix = "system/signature/"
)

// isPublishedRootSignature: the entity at h is a signature whose target is a
// published-root entity.
func isPublishedRootSignature(cs store.ContentStore, h hash.Hash) bool {
	if cs == nil || h.IsZero() {
		return false
	}
	sigEnt, ok := cs.Get(h)
	if !ok || sigEnt.Type != types.TypeSignature {
		return false
	}
	var sig types.SignatureData
	if err := ecf.Decode(sigEnt.Data, &sig); err != nil {
		return false
	}
	target, ok := cs.Get(sig.Target)
	return ok && target.Type == types.TypePeerPublishedRoot
}

func (t *RootTracker) isConfigPath(path string) bool {
	_, bare := store.SplitNamespace(path)
	return strings.HasPrefix(bare, trackingConfigPrefix)
}

// pathUnderPrefix checks whether a tree change event path falls under a
// tracked prefix. Handles both absolute prefixes (/{peerID}/data/) and
// peer-relative prefixes (data/) by comparing in the same space.
func (t *RootTracker) pathUnderPrefix(path, prefix string) bool {
	if strings.HasPrefix(prefix, "/") {
		// Absolute prefix: compare directly against the absolute event path.
		return strings.HasPrefix(path, prefix)
	}
	// Peer-relative prefix: strip namespace from path and compare.
	_, bare := store.SplitNamespace(path)
	return strings.HasPrefix(bare, prefix)
}

func (t *RootTracker) debugf(format string, args ...interface{}) {
	if t.debugLog != nil {
		t.debugLog.Printf("[root-tracker] "+format, args...)
	}
}
