package localfiles

import (
	"context"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// configPathPrefix is the tree prefix under which root configs are persisted.
// AddRoot writes each root config at configPathPrefix + name.
const configPathPrefix = "system/config/local/files/"

const handlerPattern = "local/files"

// Handler implements the local/files domain handler per DOMAIN-LOCAL-FILES.md.
type Handler struct {
	mu       sync.Mutex
	roots    map[string]*RootMapping
	watchers map[string]*watcher
	// trashRetention is how long a trashed file is kept; zero is
	// DefaultTrashRetention.
	trashRetention time.Duration
	localNS        string // local peer ID for namespace stripping in reverse write
	logger         *log.Logger
	statCache      *statCache // L7 stat-cache per §10.2 SHOULD (Git racy-clean shape)
	modes          *modeProbe // FILES A14-7: which file systems keep modes

	// ownState is the peer's own state, canonical, and ownStateKnown whether
	// it has been declared (SetOwnState, L-10). Guarded by mu.
	ownState      []string
	ownStateKnown bool

	// stopReverse ends the reverse-write loop; reversing counts it (Close).
	stopReverse context.CancelFunc
	reversing   sync.WaitGroup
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

func (h *Handler) Name() string { return "local-files" }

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
	return nil
}

// StartWatching starts the fsnotify watcher for a named root. Call after AddRoot.
// The peerIdentityHash is the content hash of the local peer's identity entity,
// used to build execution context for watcher-triggered tree writes. It refuses
// until the local peer is named (SetLocalPeerID).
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

	h.mu.Lock()
	old, hadOld := h.watchers[rootName]
	h.watchers[rootName] = w
	h.mu.Unlock()
	// Outside h.mu: Stop waits for the replaced watcher's final flush.
	if hadOld {
		old.Stop()
	}

	w.Start(ctx)
	h.persistWatcherState(cs, own, rootName, "active", debounceMs, "")
	return nil
}

// persistWatcherState writes the watcher's liveness for a root to the tree at
// system/config/local/files/watch/{rootName} (row 3). handleWatch persists the
// same shape for the explicit `watch` operation; this covers the auto/restart
// path (StartWatching from Load / AddRoot) so watcher liveness is a tree fact
// on every path, readable by any implementation. Best-effort: a persistence
// failure must not stop the watcher, which is already running.
func (h *Handler) persistWatcherState(cs store.ContentStore, li store.LocationIndex, rootName, status string, debounceMs uint64, errMsg string) {
	if li == nil || cs == nil {
		return
	}
	wc := WatcherConfigData{RootName: rootName, Status: status, ErrorMessage: errMsg}
	if debounceMs > 0 {
		wc.DebounceMs = &debounceMs
	}
	ent, err := wc.ToEntity()
	if err != nil {
		return
	}
	if _, err := cs.Put(ent); err != nil {
		h.logf("local-files: persist watcher state for %q: %v", rootName, err)
		return
	}
	if err := li.Set("system/config/local/files/watch/"+rootName, ent.ContentHash); err != nil {
		h.logf("local-files: persist watcher state for %q: %v", rootName, err)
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
		Name:    "local-files",
		Operations: map[string]types.HandlerOperationSpec{
			"read":   {OutputType: TypeFile},
			"write":  {InputType: TypeWriteRequest, OutputType: TypeFile},
			"list":   {OutputType: TypeDirectory},
			"delete": {OutputType: TypeDeleted},
			"watch":  {InputType: TypeWatchRequest, OutputType: TypeWatcherConfig},
			// v1.6 DRAFT 4 §3.2: a mounted file's bytes are read through
			// the folder, under a grant on the file's path.
			"get-request": {InputType: TypeGetRequest, OutputType: types.TypeContentGetResponse},
		},
		InternalScope: []types.GrantEntry{
			// §3.1's domain-native prefix, and (LF-2) the prefix of every
			// root this peer serves: the files plane mounts a person's
			// folder at files/{id}/ (APP-CONVENTION-FILES), so files/* is
			// declared beside local/files/*. A root under neither is not
			// mounted (StartWatching) unless a deployment widens this grant,
			// which is the administration configuring that root already is.
			{
				Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
				Resources:  types.CapabilityScope{Include: []string{"local/files/*", "files/*"}},
				Operations: types.CapabilityScope{Include: []string{"get", "put"}},
			},
			{
				Handlers:   types.CapabilityScope{Include: []string{"system/subscription"}},
				Resources:  types.CapabilityScope{Include: []string{"local/files/*", "files/*"}},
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
			// LF-3: reading the root mappings at startup, and the watcher
			// configuration `watch` writes (§9: handler-authorized).
			{
				Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
				Resources:  types.CapabilityScope{Include: []string{"system/config/local/files/*"}},
				Operations: types.CapabilityScope{Include: []string{"get"}},
			},
			{
				Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
				Resources:  types.CapabilityScope{Include: []string{"system/config/local/files/watch/*"}},
				Operations: types.CapabilityScope{Include: []string{"put"}},
			},
		},
	}
}

// ErrRootNotCovered is LF-2's refusal: a root whose prefix LOCAL-FILES' own
// grant does not cover is not mounted.
var ErrRootNotCovered = errors.New("local-files: root not mounted")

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

// SetLocalPeerID names the peer this handler runs on, and starts nothing. A
// watcher's writes are judged in that peer's frame (ownIndex, rootCovered), so
// StartWatching refuses until the peer is named. StartReverseWrite names it
// too; an embedder that writes tree→disk itself and runs no reverse-write loop
// names it here (workbench-go W-18a-1). It refuses an id that does not decode
// (§7.4), and a different id once the handler is named: every watcher already
// running judges its writes in the first frame.
func (h *Handler) SetLocalPeerID(id crypto.PeerID) error {
	if !crypto.DecodesAsPeerID(id) {
		return fmt.Errorf("local-files: %q does not decode as a peer id", string(id))
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.localNS != "" && h.localNS != string(id) {
		return fmt.Errorf("local-files: the local peer is already named %s, and cannot be renamed %s", h.localNS, id)
	}
	h.localNS = string(id)
	return nil
}

// ownIndex is the index LOCAL-FILES' own code writes through (core -C Am. 8
// §14; DOMAIN-LOCAL-FILES §9): the peer's, judged against its grant, so a
// watcher writes only what that grant covers — local/files/* — whatever
// prefix a root config names. Until 2026-12-10 a watcher wrote through the
// peer's index, judged by nothing. It refuses with no local peer named yet
// (SetLocalPeerID or StartReverseWrite names it): a path cannot be placed
// without it.
func (h *Handler) ownIndex(cs store.ContentStore, li store.LocationIndex, identity hash.Hash) (store.LocationIndex, error) {
	h.mu.Lock()
	local := h.localNS
	h.mu.Unlock()
	if local == "" {
		return nil, fmt.Errorf("local-files: the local peer is not named yet, so a watcher's writes cannot be judged")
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
}

// Handle dispatches to the appropriate operation.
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
			"local/files handler does not support operation: "+req.Operation)
		return resp, nil
	}
}

func (h *Handler) logf(format string, args ...any) {
	if h.logger != nil {
		h.logger.Printf(format, args...)
	}
}

// Load rehydrates root mappings from configs persisted in the tree under
// system/config/local/files/* and restarts the fsnotify watchers for each
// loaded root. Call once during peer startup after the content store and
// location index are wired (the same point at which subscription.Engine.Load
// runs) so a restart with an existing identity-aware peer + SQLite store
// resumes filesystem watching automatically.
//
// Mirrors GUIDE-RESTART-AND-PERSISTENCE §3 RE-1: the canonical
// in-memory-from-tree rebuild pattern. Idempotent — re-running with the same
// tree content rewrites the in-memory map without side effects.
//
// Watcher-config entities at system/config/local/files/watch/* are not roots;
// they're created by the watch operation and replay through a different path.
// Load filters by entity type so only TypeRootConfig entries are processed.
func (h *Handler) Load(ctx context.Context, cs store.ContentStore, li store.LocationIndex, peerIdentityHash hash.Hash) error {
	if li == nil || cs == nil {
		return nil
	}
	loaded := 0
	rootConfigs := 0
	for _, entry := range li.List(configPathPrefix) {
		// The location index returns PEER-QUALIFIED paths
		// (/{peer}/system/config/local/files/{name}) while configPathPrefix is
		// the bare relative form — so a plain TrimPrefix does not match and the
		// remainder keeps its slashes, tripping the "/" guard and skipping EVERY
		// root on restart (workbench-go row 10: mount lists healthy, every write
		// 404s, the watcher never restarts). relativeUnder handles both the bare
		// and peer-qualified forms.
		rel, under := relativeUnder(entry.Path, configPathPrefix)
		// Skip the watch/ sub-namespace (watcher configs, not root configs) and
		// anything not directly under the prefix.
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
			h.logf("local-files: skip malformed root config at %s: %v", entry.Path, err)
			continue
		}
		name := rel
		if err := h.addRootInMemory(name, cfg); err != nil {
			h.logf("local-files: skip root %q: %v", name, err)
			continue
		}
		if err := h.StartWatching(ctx, name, cs, li, peerIdentityHash); err != nil {
			h.logf("local-files: start watcher for %q failed: %v", name, err)
			continue
		}
		loaded++
	}
	if loaded > 0 {
		h.logf("local-files: rehydrated %d root(s) from tree", loaded)
	} else if rootConfigs > 0 {
		// The silent state row 10 lived in: root configs exist in the tree but
		// none rehydrated. Surface the discrepancy rather than logging nothing.
		h.logf("local-files: WARNING rehydrated 0 of %d root config(s) from tree — mounts will 404 (path form mismatch?)", rootConfigs)
	}
	return nil
}

// relativeUnder returns the tail of a possibly peer-qualified index path below
// a bare relative prefix, and whether the path is under that prefix. It is
// correct for BOTH the bare form ("system/config/local/files/x") and the
// peer-qualified form ("/{peer}/system/config/local/files/x"), because a helper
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
	absRoot, err := filepath.Abs(cfg.FilesystemRoot)
	if err != nil {
		return fmt.Errorf("resolve filesystem root: %w", err)
	}
	prefix := cfg.Prefix
	if prefix != "" && !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	ownState, err := h.ownStateLocked()
	if err != nil {
		return err
	}
	// Idempotent: overwrite an existing same-named root rather than failing
	// the overlap check against itself.
	if _, exists := h.roots[name]; !exists {
		if err := h.checkOverlapLocked(prefix); err != nil {
			return err
		}
	}

	h.roots[name] = &RootMapping{
		ownState:           ownState,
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
