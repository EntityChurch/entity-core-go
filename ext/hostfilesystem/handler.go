package hostfilesystem

import (
	"time"

	"context"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// configPathPrefix is the tree prefix under which root configs are persisted.
// AddRoot writes each root config at configPathPrefix + name.
// configPathPrefix holds a root's configuration, written by whoever
// administers the peer; watchPathPrefix holds its watcher state, written by
// the handler. Two subtrees, so the handler's grant to write one never
// writes the other (Am. 3 14.5; go A-13i-2).
const (
	configPathPrefix = "system/config/host/filesystem/root/"
	watchPathPrefix  = "system/config/host/filesystem/watch/"
)

const handlerPattern = "host/filesystem"

// Handler implements the host/filesystem domain handler per DOMAIN-LOCAL-FILES.md.
type Handler struct {
	mu       sync.Mutex
	roots    map[string]*RootMapping
	watchers map[string]*watcher
	// trashRetention is how long a trashed file is kept (Am. 7 18.3); zero
	// is DefaultTrashRetention.
	trashRetention time.Duration
	localNS        string // local peer ID for namespace stripping in reverse write
	logger         *log.Logger
	statCache      *statCache // L7 stat-cache per §10.2 SHOULD (Git racy-clean shape)
	modes          *modeProbe // FILES A14-7: which file systems keep modes

	// exclusions is the operator's list (§8.4), and exclusionsKnown whether
	// it has been declared (SetExclusions). Guarded by mu.
	exclusions      exclusions
	exclusionsKnown bool

	// stopReverse ends the reverse-write loop; reversing counts it (Close).
	stopReverse context.CancelFunc
	reversing   sync.WaitGroup

	// evidence is which entity this peer has seen on its disk at each path
	// (diskstate.go): what lets an enumeration unbind (Am. 6) without
	// unbinding a delivery whose write has not landed (§5.6).
	evidence diskEvidence
	// lostEvents is A14-2's detected drop: a tree event the reverse write
	// would have received was lost (NoteEventsLost, reconcile_state.go).
	lostEvents atomic.Bool
	// reconcileRuns and reconcileFound count A14-2's reconciles and the
	// paths they found, for the logs and the tests.
	reconcileRuns, reconcileFound atomic.Int64
	// The disk evidence's periodic write (seen_file.go).
	seenOnce           sync.Once
	seenStop, seenDone chan struct{}

	// pending is §5.3's pending reverse writes (pending.go); diskStateMu
	// orders every read-modify-write of a root's disk-state record.
	pending     pendingSet
	diskStateMu sync.Mutex
	// reverseCS and reverseLI are the reverse write's store and index
	// (StartReverseWrite), where a root with no watcher keeps its record.
	reverseCS store.ContentStore
	reverseLI store.LocationIndex
}

// NewHandler creates a new local files handler.
func NewHandler(logger *log.Logger) *Handler {
	return &Handler{
		roots:     make(map[string]*RootMapping),
		watchers:  make(map[string]*watcher),
		logger:    logger,
		statCache: newStatCache(),
		modes:     defaultModeProbe,
	}
}

func (h *Handler) Name() string { return "host-filesystem" }

// Close stops all active watchers and releases their inotify instances.
// Safe to call multiple times — second and subsequent calls find an empty
// watchers map and are no-ops. Returns nil; individual watcher Stop()
// errors are swallowed (best-effort teardown).
//
// Surfaced by workbench-go Stage 4 multi-peer suite — multi-peer-per-process
// tests accumulate inotify instances until Linux's per-user
// fs.inotify.max_user_instances cap (default 128) is hit. See the
// workbench watcher-close feedback. Production peers
// (one peer per process, long-lived) don't bite the cap; the close path
// is for test harnesses + embedded-mode consumers that spin up many
// peers in one process.
//
// Wire via peer.WithCloseFunc(func() { _ = filesH.Close() }) so the
// peer's Close() drives watcher teardown automatically.
//
// Close returns only once every watcher (its final flush included) and the
// reverse-write loop have exited, so the store can be closed after it
// (W-25c-4). It waits outside h.mu: a reverse write in flight may need it.
func (h *Handler) Close() error {
	h.mu.Lock()
	ws := make([]*watcher, 0, len(h.watchers))
	for _, w := range h.watchers {
		ws = append(ws, w)
	}
	h.watchers = map[string]*watcher{}
	stopReverse := h.stopReverse
	h.mu.Unlock()
	for _, w := range ws {
		w.Stop()
	}
	if stopReverse != nil {
		stopReverse()
	}
	h.reversing.Wait()
	// The disk evidence, written last: nothing changes it now (A14-2).
	h.stopSeenFlusher()
	return nil
}

// StartWatching starts the fsnotify watcher for a named root. Call after AddRoot.
// The peerIdentityHash is the content hash of the local peer's identity entity,
// used to build execution context for watcher-triggered tree writes.
func (h *Handler) StartWatching(ctx context.Context, rootName string, cs store.ContentStore, li store.LocationIndex, peerIdentityHash hash.Hash) error {
	h.mu.Lock()
	root, exists := h.roots[rootName]
	if !exists {
		h.mu.Unlock()
		return fmt.Errorf("root %q not found", rootName)
	}
	h.mu.Unlock()

	// Look up the handler grant for background context.
	var capHash hash.Hash
	if gh, ok := li.Get("system/capability/grants/" + handlerPattern); ok {
		capHash = gh
	}

	const debounceMs = 2000
	own, err := h.ownIndex(cs, li, peerIdentityHash)
	if err != nil {
		return err
	}
	// LF-2: the watcher, the lazy population on read and the reverse write
	// run on LOCAL-FILES' own grant (§9), so a root is mounted only where
	// that grant covers its prefix. One it does not cover is not mounted —
	// unmapped, so nothing of it is served or written — and its watcher
	// state reads error naming the prefix: never half-mounted, writing one
	// direction and refused in the other.
	if err := h.rootCovered(cs, li, peerIdentityHash, root.Prefix); err != nil {
		h.mu.Lock()
		if h.roots[rootName] == root {
			delete(h.roots, rootName)
		}
		h.mu.Unlock()
		msg := fmt.Sprintf("root %q is not mounted: LOCAL-FILES' grant does not cover its prefix %q (DOMAIN-LOCAL-FILES §3.1, §9): %v", rootName, root.Prefix, err)
		h.persistWatcherState(cs, own, rootName, "error", 0, msg)
		return fmt.Errorf("%w: %s", ErrRootNotCovered, msg)
	}
	// Am. 7 18.1: the directory at the root's path is the one configured,
	// or nothing of it is bound or unbound.
	if err := checkRootIdentity(cs, own, rootName, root.FSRoot); errors.Is(err, ErrRootIdentityChanged) {
		h.persistWatcherState(cs, own, rootName, "error", 0, ErrRootIdentityChanged.Error())
		return fmt.Errorf("host-filesystem: root %q: %w (Am. 7 18.1): write its configuration again to accept this directory", rootName, err)
	}
	// §8.5a: the collisions and unbound names recorded before this start.
	restoreNames(cs, own, root)
	w, err := newWatcher(root, debounceMs, cs, own, h.logger, h.statCache)
	if err != nil {
		// Row 3: record watcher liveness as a TREE FACT so any renderer can
		// read it, not just an in-process Go consumer. A restart/auto-started
		// watcher that failed to start otherwise reads identically to a healthy
		// one — the silent state a Local Files panel had to print "unknown" for.
		h.persistWatcherState(cs, own, rootName, "error", 0, err.Error())
		return fmt.Errorf("create watcher: %w", err)
	}
	w.bgCtx = &store.MutationContext{
		AuthorHash:     peerIdentityHash,
		CapabilityHash: capHash,
		HandlerPattern: handlerPattern,
		Operation:      "watch",
	}
	w.owner = h

	h.mu.Lock()
	old, hadOld := h.watchers[rootName]
	h.watchers[rootName] = w
	h.mu.Unlock()
	// §5.3, §5.6: the pending writes recorded before this start.
	h.restorePending(cs, own, root)
	// Outside h.mu: Stop waits for the replaced watcher's final flush.
	if hadOld {
		old.Stop()
	}

	// A14-2: what this peer last saw on its disk, before the initial scan;
	// then what the scan did not meet.
	h.beginRoot(root)
	w.Start(ctx)
	h.startReconciled(root)
	h.persistWatcherState(cs, own, rootName, "active", debounceMs, "")
	return nil
}

// persistWatcherState writes the watcher's liveness for a root to the tree at
// system/config/host/filesystem/watch/{rootName} (§2.6, row 3). handleWatch persists the
// same shape for the explicit `watch` operation; this covers the auto/restart
// path (StartWatching from Load / AddRoot) so watcher liveness is a tree fact
// on every path, readable by any implementation. Best-effort: a persistence
// failure must not stop the watcher, which is already running.
//
// The owner's max_unbind_fraction is kept. A hold is not: a watcher that
// starts holds nothing yet (Am. 8 19.1: a confirmation is never carried to a
// hold it did not name).
func (h *Handler) persistWatcherState(cs store.ContentStore, li store.LocationIndex, rootName, status string, debounceMs uint64, errMsg string) {
	if li == nil || cs == nil {
		return
	}
	if err := updateWatcherState(cs, li, rootName, func(c *WatcherConfigData) {
		c.Status = status
		c.ErrorMessage = errMsg
		c.DebounceMs = nil
		if debounceMs > 0 {
			c.DebounceMs = &debounceMs
		}
		c.Hold = ""
		c.HeldUnbinds = nil
		c.ConfirmHold = ""
	}); err != nil {
		h.logf("host-filesystem: persist watcher state for %q: %v", rootName, err)
	}
}

// Manifest returns the handler's self-description (v1.2 §5.5).
//
// The system/content grant (ingest, get) is load-bearing: read/write
// chunk through ext/content's CONTENT v3.6 substrate and persist blob +
// chunk entities by hash. The system/content/descriptor/* tree:put
// grant declares potential authority for descriptor publication; the
// actual write is gated per-root by RootConfig.PublishDescriptors at
// the read call site.
func (h *Handler) Manifest() types.HandlerManifestData {
	return types.HandlerManifestData{
		Pattern: handlerPattern,
		Name:    "host-filesystem",
		Operations: map[string]types.HandlerOperationSpec{
			"read":   {OutputType: TypeFile},
			"write":  {InputType: TypeWriteRequest, OutputType: TypeFile},
			"list":   {InputType: TypeListRequest, OutputType: TypeDirectory},
			"delete": {OutputType: TypeDeleted},
			"watch":  {InputType: TypeWatchRequest, OutputType: TypeWatcherConfig},
			// v1.6 DRAFT 4 §3.2: a mounted file's bytes are read through
			// the folder, under a grant on the file's path.
			"get-request": {InputType: TypeGetRequest, OutputType: types.TypeContentGetResponse},
		},
		InternalScope: []types.GrantEntry{
			// §3.1: every root's prefix is host/filesystem/{root}/ by
			// construction (§2.5), so this is the prefix of every root this
			// peer serves. Nothing else is declared, files/* included: a root
			// is at host/filesystem/{root}/ and nowhere else (proposal Am. 4
			// §15.1, core §6.8). StartWatching still refuses a root this
			// grant does not cover (LF-2).
			{
				Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
				Resources:  types.CapabilityScope{Include: []string{"host/filesystem/*"}},
				Operations: types.CapabilityScope{Include: []string{"get", "put"}},
			},
			{
				Handlers:   types.CapabilityScope{Include: []string{"system/subscription"}},
				Resources:  types.CapabilityScope{Include: []string{"host/filesystem/*"}},
				Operations: types.CapabilityScope{Include: []string{"subscribe", "unsubscribe"}},
			},
			{
				Handlers:   types.CapabilityScope{Include: []string{"system/content"}},
				Resources:  types.CapabilityScope{Include: []string{"system/content"}},
				Operations: types.CapabilityScope{Include: []string{"ingest", "get"}},
			},
			{
				Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
				Resources:  types.CapabilityScope{Include: []string{"system/content/descriptor/*"}},
				Operations: types.CapabilityScope{Include: []string{"put"}},
			},
			// LF-3 and Am. 3 14.5: the handler reads the root mappings at
			// startup and writes only the watcher state. Root
			// configurations are written by whoever administers the peer
			// (AddRoot), never through this grant.
			{
				Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
				Resources:  types.CapabilityScope{Include: []string{configPathPrefix + "*"}},
				Operations: types.CapabilityScope{Include: []string{"get"}},
			},
			{
				Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
				Resources:  types.CapabilityScope{Include: []string{watchPathPrefix + "*"}},
				Operations: types.CapabilityScope{Include: []string{"get", "put"}},
			},
		},
	}
}

// ErrRootNotCovered is LF-2's refusal: a root whose prefix LOCAL-FILES' own
// grant does not cover is not mounted.
var ErrRootNotCovered = errors.New("host-filesystem: root not mounted")

// rootGrant is what serving a root takes of LOCAL-FILES' grant (LF-2):
// system/tree get and put, and system/subscription subscribe and unsubscribe,
// on the root's prefix.
func rootGrant(prefix string) []types.GrantEntry {
	under := []string{strings.TrimSuffix(prefix, "/") + "/*"}
	return []types.GrantEntry{
		{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: under},
			Operations: types.CapabilityScope{Include: []string{"get", "put"}},
		},
		{
			Handlers:   types.CapabilityScope{Include: []string{"system/subscription"}},
			Resources:  types.CapabilityScope{Include: under},
			Operations: types.CapabilityScope{Include: []string{"subscribe", "unsubscribe"}},
		},
	}
}

// rootCovered is nil when LOCAL-FILES' grant, as bound and verified now,
// covers rootGrant(prefix). It fails closed with no local peer named, and
// with no grant bound.
func (h *Handler) rootCovered(cs store.ContentStore, li store.LocationIndex, identity hash.Hash, prefix string) error {
	h.mu.Lock()
	local := h.localNS
	h.mu.Unlock()
	if local == "" {
		return fmt.Errorf("the local peer is not named yet, so the grant cannot be read in its frame")
	}
	return handler.OwnGrantCovers(store.DurableContent(cs), store.DurableIndex(li), crypto.PeerID(local), identity, handlerPattern, rootGrant(prefix))
}

// ownIndex is the index LOCAL-FILES' own code writes through (core -C Am. 8
// §14; DOMAIN-LOCAL-FILES §9): the peer's, judged against its grant, so a
// watcher writes only what that grant covers — host/filesystem/* — whatever
// prefix a root config names. Until 2026-12-10 a watcher wrote through the
// peer's index, judged by nothing. It refuses with no local peer named yet
// (StartReverseWrite names it): a path cannot be placed without it.
func (h *Handler) ownIndex(cs store.ContentStore, li store.LocationIndex, identity hash.Hash) (store.LocationIndex, error) {
	h.mu.Lock()
	local := h.localNS
	h.mu.Unlock()
	if local == "" {
		return nil, fmt.Errorf("host-filesystem: the local peer is not named yet, so a watcher's writes cannot be judged")
	}
	return handler.NewOwnCode(store.DurableContent(cs), store.DurableIndex(li), crypto.PeerID(local), identity, handlerPattern).Index(), nil
}

// RegisterTypes registers domain types into the type registry.
func (h *Handler) RegisterTypes(r *types.TypeRegistry) {
	// Register DirectoryEntryData first (referenced by DirectoryData).
	r.ReflectType(TypeDirectoryEntry, reflect.TypeOf(DirectoryEntryData{}))

	r.ReflectType(TypeFile, reflect.TypeOf(FileData{}))
	// L-1: the record bound at a mount's paths (APP-CONVENTION-FILES F-2).
	r.ReflectType(TypeAppFile, reflect.TypeOf(AppFileData{}))
	// FILES Amendment 14: what a mount's paths bind, and the declaration
	// beside a file entry.
	r.ReflectType(TypeBundleFile, reflect.TypeOf(BundleFileData{}))
	r.ReflectType(TypeBundleLink, reflect.TypeOf(BundleLinkData{}))
	r.ReflectType(TypeBundleDirectory, reflect.TypeOf(BundleDirectoryData{}))
	r.ReflectType(TypeDeclaration, reflect.TypeOf(DeclarationData{}))
	r.ReflectType(TypeDirectory, reflect.TypeOf(DirectoryData{}))
	r.ReflectType(TypeDeleted, reflect.TypeOf(DeletedData{}))
	r.ReflectType(TypeRootConfig, reflect.TypeOf(RootConfigData{}))
	r.ReflectType(TypeWatcherConfig, reflect.TypeOf(WatcherConfigData{}))
	r.ReflectType(TypeWriteRequest, reflect.TypeOf(WriteRequestData{}))
	r.ReflectType(TypeWatchRequest, reflect.TypeOf(WatchRequestData{}))
	r.ReflectType(TypeGetRequest, reflect.TypeOf(GetRequestData{}))
	r.ReflectType(TypeListRequest, reflect.TypeOf(ListRequestData{}))
}

// Handle dispatches to the operation. Admission is the core's: dispatch has
// checked the presented capability (core §5.2, check_permission), and the
// handler adds no rule of its own on top of it (Amendment 3, 14.1). A further
// decision from the caller's grants goes through check_path_permission, never
// a field match.
func (h *Handler) Handle(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	switch req.Operation {
	case "read":
		return h.handleRead(ctx, req)
	case "write":
		return h.handleWrite(ctx, req)
	case "list":
		return h.handleList(ctx, req)
	case "delete":
		return h.handleDelete(ctx, req)
	case "watch":
		return h.handleWatch(ctx, req)
	case "get-request":
		return h.handleGetRequest(ctx, req)
	default:
		resp, _ := handler.NewErrorResponse(501, "unsupported_operation",
			"host/filesystem handler does not support operation: "+req.Operation)
		return resp, nil
	}
}

func (h *Handler) logf(format string, args ...any) {
	if h.logger != nil {
		h.logger.Printf(format, args...)
	}
}

// Load rehydrates root mappings from configs persisted in the tree under
// system/config/host/filesystem/root/* and restarts the fsnotify watchers for each
// loaded root. Call once during peer startup after the content store and
// location index are wired (the same point at which subscription.Engine.Load
// runs) so a restart with an existing identity-aware peer + SQLite store
// resumes filesystem watching automatically.
//
// Mirrors GUIDE-RESTART-AND-PERSISTENCE §3 RE-1: the canonical
// in-memory-from-tree rebuild pattern. Idempotent — re-running with the same
// tree content rewrites the in-memory map without side effects.
//
// Watcher state lives in its own subtree (watchPathPrefix), never under the
// root configurations; Load still filters by entity type.
func (h *Handler) Load(ctx context.Context, cs store.ContentStore, li store.LocationIndex, peerIdentityHash hash.Hash) error {
	if li == nil || cs == nil {
		return nil
	}
	loaded := 0
	rootConfigs := 0
	for _, entry := range li.List(configPathPrefix) {
		// The location index returns PEER-QUALIFIED paths
		// (/{peer}/system/config/host/filesystem/{name}) while configPathPrefix is
		// the bare relative form — so a plain TrimPrefix does not match and the
		// remainder keeps its slashes, tripping the "/" guard and skipping EVERY
		// root on restart (workbench-go row 10: mount lists healthy, every write
		// 404s, the watcher never restarts). relativeUnder handles both the bare
		// and peer-qualified forms.
		rel, under := relativeUnder(entry.Path, configPathPrefix)
		// Only an entry directly under the prefix names a root.
		if !under || rel == "" || strings.Contains(rel, "/") {
			continue
		}
		ent, ok := cs.Get(entry.Hash)
		if !ok || ent.Type != TypeRootConfig {
			continue
		}
		rootConfigs++
		cfg, err := RootConfigDataFromEntity(ent)
		if err != nil {
			h.logf("host-filesystem: skip malformed root config at %s: %v", entry.Path, err)
			continue
		}
		name := rel
		if err := h.addRootInMemory(name, cfg); err != nil {
			h.logf("host-filesystem: skip root %q: %v", name, err)
			continue
		}
		if err := h.StartWatching(ctx, name, cs, li, peerIdentityHash); err != nil {
			h.logf("host-filesystem: start watcher for %q failed: %v", name, err)
			continue
		}
		loaded++
	}
	if loaded > 0 {
		h.logf("host-filesystem: rehydrated %d root(s) from tree", loaded)
	} else if rootConfigs > 0 {
		// The silent state row 10 lived in: root configs exist in the tree but
		// none rehydrated. Surface the discrepancy rather than logging nothing.
		h.logf("host-filesystem: WARNING rehydrated 0 of %d root config(s) from tree — mounts will 404 (path form mismatch?)", rootConfigs)
	}
	return nil
}

// relativeUnder returns the tail of a possibly peer-qualified index path below
// a bare relative prefix, and whether the path is under that prefix. It is
// correct for BOTH the bare form ("system/config/host/filesystem/x") and the
// peer-qualified form ("/{peer}/system/config/host/filesystem/x"), because a helper
// that assumes one form is exactly how row 10 recurred.
func relativeUnder(path, prefix string) (string, bool) {
	if rest, ok := strings.CutPrefix(path, prefix); ok {
		return rest, true
	}
	// Peer-qualified: strip a leading "/{peer}/" and retry.
	trimmed := strings.TrimPrefix(path, "/")
	if slash := strings.IndexByte(trimmed, '/'); slash >= 0 {
		if rest, ok := strings.CutPrefix(trimmed[slash+1:], prefix); ok {
			return rest, true
		}
	}
	return "", false
}

// addRootInMemory rebuilds the in-memory RootMapping without re-persisting
// the config entity. Used by Load to restore state from configs already in
// the tree — AddRoot is the create path (persists + maps); this is the
// rehydrate path.
func (h *Handler) addRootInMemory(name string, cfg RootConfigData) error {
	if err := ValidRootName(name); err != nil {
		return err
	}
	absRoot, err := filepath.Abs(cfg.FilesystemRoot)
	if err != nil {
		return fmt.Errorf("resolve filesystem root: %w", err)
	}
	prefix := RootPrefix(name)
	if !cfg.ReadOnly { // a read-only root is never written, so it keeps the legacy trash, refused
		h.migrateLegacyTrash(absRoot)
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	ex, err := h.exclusionsLocked()
	if err != nil {
		return err
	}

	h.roots[name] = &RootMapping{
		exclusions:         ex,
		Name:               name,
		Prefix:             prefix,
		FSRoot:             absRoot,
		ReadOnly:           cfg.ReadOnly,
		Exclude:            cfg.Exclude,
		Include:            cfg.Include,
		PublishDescriptors: cfg.PublishDescriptors,
	}
	return nil
}

// RemoveRoot is the owner's removal of a root's configuration, the inverse
// of AddRoot: the configuration at system/config/host/filesystem/root/{name}
// is unbound and the root is unconfigured (unconfigure).
func (h *Handler) RemoveRoot(name string, li store.LocationIndex) error {
	if _, _, err := li.Remove(configPathPrefix + name); err != nil {
		return fmt.Errorf("unbind root config %q: %w", name, err)
	}
	h.unconfigure(name)
	return nil
}

// unconfigure is a root whose configuration was removed, by RemoveRoot or by
// any write that unbinds it in the tree (reverseWriteLoop). The root is no
// longer mapped, so every operation under it answers 404
// root_mapping_not_found and nothing under it reaches the disk (§8.1), and
// its watcher stops: events it observed while the root was configured go out
// in its final flush, and nothing after.
//
// ⛔ Am. 12 A12-1: nothing under host/filesystem/{name}/ is unbound. An unbind
// there is a deletion, carried to every replica sharing the prefix, and the
// removal of a configuration says nothing about the files. The disk-state
// record is kept (A12-2: the host's to keep or drop).
func (h *Handler) unconfigure(name string) {
	h.mu.Lock()
	delete(h.roots, name)
	w, ok := h.watchers[name]
	if ok {
		delete(h.watchers, name)
	}
	h.mu.Unlock()
	if ok {
		w.Stop() // waits for its final flush; never under h.mu
	}
}
