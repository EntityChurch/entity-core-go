package localfiles

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/content"
	"go.entitychurch.org/entity-core-go/ext/content/chunker"

	"github.com/fsnotify/fsnotify"
)

// fsEventType represents the coalesced type of a filesystem event.
type fsEventType int

const (
	fsCreated fsEventType = iota
	fsUpdated
	fsDeleted
)

// watcher monitors a filesystem directory for changes and translates them
// into entity tree writes (§6).
type watcher struct {
	mu         sync.Mutex
	root       *RootMapping
	debounceMs uint64
	fsw        *fsnotify.Watcher
	cs         store.ContentStore
	li         store.LocationIndex
	logger     *log.Logger
	cancel     context.CancelFunc
	bgCtx      *store.MutationContext // background context for watcher writes; each write takes a copy (writeCtx)
	cache      *statCache             // L7 fast-path; shared with handler

	// Debounce buffer: relative path → latest event type.
	pending map[string]fsEventType
	timer   *time.Timer

	// running counts the event loop and an armed debounce flush, so Stop
	// returns only once neither can still be writing (W-25c-4). stopped
	// refuses a flush armed after Stop.
	running sync.WaitGroup
	stopped bool

	// flushMu runs one flush at a time. The event loop's final flush (on
	// cancel or Stop) and a debounce flush already fired would otherwise
	// overlap: both write through the store's cascade, and one path's writes
	// could land out of order (W-02b-1).
	flushMu sync.Mutex
}

func newWatcher(root *RootMapping, debounceMs uint64, cs store.ContentStore, li store.LocationIndex, logger *log.Logger, cache *statCache) (*watcher, error) {
	fsw, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, err
	}

	// Add the root directory and subdirectories.
	err = filepath.Walk(root.FSRoot, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() {
			name := info.Name()
			if matchesExclude(name, root.Exclude) {
				return filepath.SkipDir
			}
			return fsw.Add(path)
		}
		return nil
	})
	if err != nil {
		fsw.Close()
		return nil, err
	}

	return &watcher{
		root:       root,
		debounceMs: debounceMs,
		fsw:        fsw,
		cs:         cs,
		li:         li,
		logger:     logger,
		cache:      cache,
		pending:    make(map[string]fsEventType),
	}, nil
}

// Start begins the watcher event loop.
func (w *watcher) Start(ctx context.Context) {
	wctx, cancel := context.WithCancel(ctx)
	w.cancel = cancel
	// Seed an initial scan: fsnotify only reports future events, so
	// pre-existing files in the watched directory would otherwise
	// never reach the tree. Walk the root once, mark every regular
	// file as fsCreated, and flush so the existing content gets
	// ingested at mount time. Future modifications come through the
	// event loop as usual.
	w.initialScan()
	w.running.Add(1)
	go func() {
		defer w.running.Done()
		w.eventLoop(wctx)
	}()
}

// initialScan walks the watched root and queues an fsCreated event
// for every regular file currently on disk, then flushes. Idempotent
// for repeated calls (debounce coalescing collapses any overlap with
// inflight events).
func (w *watcher) initialScan() {
	w.mu.Lock()
	_ = filepath.Walk(w.root.FSRoot, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil {
			return nil
		}
		if info.IsDir() {
			if matchesExclude(info.Name(), w.root.Exclude) {
				return filepath.SkipDir
			}
			return nil
		}
		if fileSkipped(info.Name(), w.root.Exclude, w.root.Include) {
			return nil
		}
		relPath, relErr := filepath.Rel(w.root.FSRoot, path)
		if relErr != nil {
			return nil
		}
		w.pending[relPath] = fsCreated
		return nil
	})
	hasPending := len(w.pending) > 0
	w.mu.Unlock()
	if hasPending {
		w.flush()
	}
}

// Stop stops the watcher and waits for it: the event loop's final flush of
// what is pending, and any debounce flush already running, finish before Stop
// returns. An owner may close the store once it has.
func (w *watcher) Stop() {
	w.mu.Lock()
	w.stopped = true
	if w.timer != nil && w.timer.Stop() {
		// It will not fire; its pending paths go out in the loop's final flush.
		w.running.Done()
	}
	w.timer = nil
	w.mu.Unlock()
	if w.cancel != nil {
		w.cancel()
	}
	w.fsw.Close()
	w.running.Wait()
}

func (w *watcher) eventLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			w.flush()
			return
		case event, ok := <-w.fsw.Events:
			if !ok {
				return
			}
			w.logf("localfiles: fs event: %s %s", event.Op, event.Name)
			w.handleFSEvent(event)
		case err, ok := <-w.fsw.Errors:
			if !ok {
				return
			}
			w.logf("localfiles: watcher error: %v", err)
		}
	}
}

func (w *watcher) handleFSEvent(event fsnotify.Event) {
	// Compute relative path.
	relPath, err := filepath.Rel(w.root.FSRoot, event.Name)
	if err != nil {
		return
	}

	// Apply exclude patterns (filename match — applies to files + dirs).
	baseName := filepath.Base(event.Name)
	if matchesExclude(baseName, w.root.Exclude) {
		return
	}

	// Skip directories (tracked implicitly via their contents). Include
	// filter does NOT apply to dirs — otherwise an Include of "*.md"
	// would refuse to add a subdir watch.
	info, err := os.Stat(event.Name)
	if err == nil && info.IsDir() {
		// If a new directory is created, add it to the watcher.
		if event.Has(fsnotify.Create) {
			w.fsw.Add(event.Name)
		}
		return
	}

	// Apply include patterns (file-only). When stat fails (e.g. a
	// delete event after the file is gone), apply Include on the
	// basename anyway — a deleted non-included file shouldn't trigger
	// downstream ingest cleanup since it was never ingested.
	if !matchesInclude(baseName, w.root.Include) {
		return
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	// Determine event type and coalesce with existing pending events (§6.3).
	var evtType fsEventType
	if event.Has(fsnotify.Remove) || event.Has(fsnotify.Rename) {
		evtType = fsDeleted
	} else if event.Has(fsnotify.Create) {
		evtType = fsCreated
	} else {
		evtType = fsUpdated
	}

	prev, hasPrev := w.pending[relPath]
	if hasPrev {
		evtType = coalesce(prev, evtType)
		if evtType == -1 {
			// created → deleted = no-op
			delete(w.pending, relPath)
			return
		}
	}
	w.pending[relPath] = evtType

	// Reset debounce timer. A timer stopped before it fired is uncounted
	// here, since its flush will never run.
	if w.stopped {
		return
	}
	if w.timer != nil && w.timer.Stop() {
		w.running.Done()
	}
	w.running.Add(1)
	w.timer = time.AfterFunc(time.Duration(w.debounceMs)*time.Millisecond, func() {
		defer w.running.Done()
		w.flush()
	})
}

// coalesce applies debounce coalescing rules (§6.3).
func coalesce(prev, next fsEventType) fsEventType {
	switch {
	case prev == fsCreated && next == fsDeleted:
		return -1 // no-op
	case prev == fsCreated && next == fsUpdated:
		return fsCreated
	case prev == fsUpdated && next == fsDeleted:
		return fsDeleted
	case prev == fsUpdated && next == fsUpdated:
		return fsUpdated
	case prev == fsDeleted && next == fsCreated:
		return fsUpdated
	default:
		return next
	}
}

// flush processes all pending events.
func (w *watcher) flush() {
	w.flushMu.Lock()
	defer w.flushMu.Unlock()
	w.mu.Lock()
	pending := w.pending
	w.pending = make(map[string]fsEventType)
	w.mu.Unlock()
	w.logf("localfiles: flush %d pending events", len(pending))

	for relPath, evtType := range pending {
		treePath := w.root.Prefix + filepath.ToSlash(relPath)

		if evtType == fsDeleted {
			if cw, ok := w.li.(store.ContextualWriter); ok && w.bgCtx != nil {
				cw.RemoveWithContext(treePath, w.writeCtx())
			} else {
				w.li.Remove(treePath)
			}
			// L7: drop cache entry; the path no longer maps to a blob.
			if w.cache != nil {
				w.cache.Invalidate(filepath.Join(w.root.FSRoot, relPath))
			}
			continue
		}

		fsPath := filepath.Join(w.root.FSRoot, relPath)

		// Apply BOTH §8.3 defenses — the same enforceContainment the EXECUTE
		// side runs, not a local approximation of half of it.
		//
		// This used to Lstat the leaf only. That refuses a symlinked FILE but
		// not a symlinked PARENT DIRECTORY: a file appearing under a planted
		// directory symlink Lstats as an ordinary file, so the watcher ingested
		// content from outside the root into the content store and the tree and
		// propagated it cross-peer. §8.3 names the watcher's debounce-flush
		// ingest as one of the six callsites that MUST apply both, and it was
		// applying one.
		if err := enforceContainment(w.root, fsPath, relPath); err != nil {
			w.logf("localfiles: watcher refusing %s: %v", fsPath, err)
			continue
		}
		if _, err := os.Lstat(fsPath); err != nil {
			// File may have been deleted between event and flush.
			continue
		}

		// Skip directories.
		info, err := os.Stat(fsPath)
		if err != nil {
			// File may have been deleted between event and flush.
			continue
		}
		if info.IsDir() {
			continue
		}

		// L-2 (v1.6 DRAFT 4 §11a, APP-CONVENTION-FILES F-3): bytes that hash,
		// under the bound blob's own chunking, to the record already bound
		// here are not a write. This is what stops a reverse write's own disk
		// write, a touch or a rescan from minting a new record that would sync
		// back to every replica.
		if unchangedOnDisk(w.cache, w.cs, w.li, treePath, fsPath) {
			continue
		}

		// L7 §10.2 fast path: a fresh stat-cache entry at the local default
		// chunking skips the read + chunk + put. Common for notification
		// storms on a file whose record this mount has not bound yet.
		var blobHash hash.Hash
		if w.cache != nil {
			if bh, ok := w.cache.Lookup(fsPath, info, types.ChunkingFastCDC, types.DefaultChunkSize); ok {
				if _, held := w.cs.Get(bh); held {
					blobHash = bh
				}
			}
		}
		if blobHash.IsZero() {
			rawBytes, err := os.ReadFile(fsPath)
			if err != nil {
				w.logf("localfiles: watcher read error for %s: %v", fsPath, err)
				continue
			}

			// CONTENT v3.6 §3.6 — chunk + persist via shared chunker. Edit
			// stability does the cost-of-edit work: a 1-byte change re-uses
			// almost all chunks; only the boundary-disturbed chunk is new.
			ranges := chunker.ChunkFastCDC(rawBytes, types.DefaultChunkSize)
			blobEnt, chunkEntities, err := content.BuildBlob(rawBytes, ranges, types.ChunkingFastCDC, types.DefaultChunkSize)
			if err != nil {
				w.logf("localfiles: watcher build blob error for %s: %v", fsPath, err)
				continue
			}
			for _, c := range chunkEntities {
				if _, err := w.cs.Put(c); err != nil {
					w.logf("localfiles: watcher chunk put error for %s: %v", fsPath, err)
					continue
				}
			}
			bh, err := w.cs.Put(blobEnt)
			if err != nil {
				w.logf("localfiles: watcher blob put error for %s: %v", fsPath, err)
				continue
			}
			blobHash = bh
			if w.cache != nil {
				w.cache.Update(fsPath, info, blobHash, types.ChunkingFastCDC, types.DefaultChunkSize)
			}
		}

		// L-1: the bound record is app/files/file. These bytes are new at
		// this path and nobody declared a writer's time, so the disk's
		// modification time is the declaration, taken once, here. No media
		// type: an extension guess is a host's display-time inference and
		// never goes into a record that travels (F-2).
		fileData := AppFileData{
			Content:    blobHash,
			Size:       uint64(info.Size()),
			ModifiedAt: diskModifiedAt(info),
		}
		fileEntity, err := fileData.ToEntity()
		if err != nil {
			w.logf("localfiles: watcher file entity error: %v", err)
			continue
		}
		fh, err := w.cs.Put(fileEntity)
		if err != nil {
			w.logf("localfiles: watcher store error: %v", err)
			continue
		}
		var setErr error
		if cw, ok := w.li.(store.ContextualWriter); ok && w.bgCtx != nil {
			_, setErr = cw.SetWithContext(treePath, fh, w.writeCtx())
		} else {
			setErr = w.li.Set(treePath, fh)
		}
		if setErr != nil {
			// Watcher is a background goroutine — no caller to propagate to.
			// Loud log is the contract: the operator must see that ingest
			// state diverged from the filesystem. Per V7 §2688 the binding
			// did not commit; the file is effectively absent from the tree.
			w.logf("localfiles: watcher bind error for %s: %v", treePath, setErr)
			continue
		}
	}
}

// writeCtx is a fresh copy of the watcher's mutation context for one write.
// A cascade consumer writes into the context it is handed (the clock hook sets
// Clock for history, later in the same cascade); a copy keeps that state to
// the one write's cascade, never carried into the next write's (W-02b-1).
func (w *watcher) writeCtx() *store.MutationContext {
	c := *w.bgCtx
	return &c
}

func (w *watcher) logf(format string, args ...any) {
	if w.logger != nil {
		w.logger.Printf(format, args...)
	}
}
