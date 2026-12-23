package hostfilesystem

import (
	"context"
	"errors"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/content"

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
	modes      *modeProbe             // FILES A14-7: which file systems keep modes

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

	// Add the root directory and subdirectories, each before it is read
	// (watchedWalk).
	err = watchedWalk(root.FSRoot, func(path string, info os.FileInfo) error {
		if skip, ok := root.skipExcluded(path, info); ok {
			return skip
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
		modes:      defaultModeProbe,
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
		if skip, ok := w.root.skipExcluded(path, info); ok {
			return skip
		}
		w.queueScanned(path, info)
		if info.IsDir() && matchesExclude(info.Name(), w.root.Exclude) && path != w.root.FSRoot {
			return filepath.SkipDir
		}
		return nil
	})
	hasPending := len(w.pending) > 0
	w.mu.Unlock()
	if hasPending {
		w.flush()
	}
}

// queueScanned queues one path a walk found, the caller holding w.mu: a
// file or a link (FILES A14-1: a link is indexed as written), and a directory
// below the root, which flush binds as a directory entry only while it is
// empty. A walk never follows a link (filepath.Walk reports it by Lstat).
func (w *watcher) queueScanned(path string, info os.FileInfo) {
	if path == w.root.FSRoot || isModeProbe(path) {
		return
	}
	if info.IsDir() {
		if matchesExclude(info.Name(), w.root.Exclude) {
			return
		}
	} else if fileSkipped(info.Name(), w.root.Exclude, w.root.Include) {
		return
	}
	relPath, err := filepath.Rel(w.root.FSRoot, path)
	if err != nil {
		return
	}
	w.pending[relPath] = fsCreated
}

// seedDir watches a directory created under the mount and queues what it
// already holds: a directory moved in arrives as one event, and fsnotify
// reports nothing about its contents. The caller holds w.mu.
func (w *watcher) seedDir(dir string) {
	_ = watchedWalk(dir, func(path string, info os.FileInfo) error {
		if skip, ok := w.root.skipExcluded(path, info); ok {
			return skip
		}
		if info.IsDir() {
			if matchesExclude(info.Name(), w.root.Exclude) {
				return filepath.SkipDir
			}
			_ = w.fsw.Add(path)
		}
		w.queueScanned(path, info)
		return nil
	})
}

// watchedWalk walks dir, calling fn for each entry, a directory BEFORE it is
// read, so a watch fn adds on it is in place when its entries are listed: a
// file created after the listing is reported by the watch, and one created
// before it is in the listing. filepath.Walk reads a directory before calling
// fn on it, and a file created between the two was in neither: the first
// files written into a directory copied in were lost for good, about 3 in
// 1000 under a burst (go -13-n §3a measurement, 2026-12-13). Entries are
// Lstat'd (never followed); one that vanished is skipped.
func watchedWalk(dir string, fn func(path string, info os.FileInfo) error) error {
	return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		return fn(path, info)
	})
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
			w.logf("host-filesystem: fs event: %s %s", event.Op, event.Name)
			w.handleFSEvent(event)
		case err, ok := <-w.fsw.Errors:
			if !ok {
				return
			}
			w.handleError(err)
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

	if isModeProbe(event.Name) {
		return
	}

	// A directory (never a link to one: Lstat, so a link is indexed as a
	// link and never watched through) is queued so flush can bind it while
	// it is empty (A14-1). Include does NOT apply to dirs — otherwise an
	// Include of "*.md" would refuse to add a subdir watch.
	info, err := os.Lstat(event.Name)
	isDir := err == nil && info.IsDir()

	// Apply include patterns (file-only). When stat fails (e.g. a
	// delete event after the file is gone), apply Include on the
	// basename anyway — a deleted non-included file shouldn't trigger
	// downstream ingest cleanup since it was never ingested.
	if !isDir && !matchesInclude(baseName, w.root.Include) {
		return
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	// A new directory is watched, and what it already holds is queued.
	if isDir && event.Has(fsnotify.Create) {
		w.seedDir(event.Name)
	}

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
	w.armFlushLocked()
}

// armFlushLocked (re)starts the debounce timer; the caller holds w.mu. A
// timer stopped before it fired is uncounted here, since its flush will
// never run.
func (w *watcher) armFlushLocked() {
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

// handleError is what the event loop does with a watcher error. An overflow
// means the kernel discarded events it will not re-emit, so the root is
// rescanned (§10.2: implementations exposing watch MUST detect overflow and
// recover by a full rescan). Any other error is logged.
func (w *watcher) handleError(err error) {
	w.logf("host-filesystem: watcher error: %v", err)
	if errors.Is(err, fsnotify.ErrEventOverflow) {
		w.logf("host-filesystem: event queue overflow: rescanning the root (§10.2)")
		w.rescan()
	}
}

// rescan is §10.2's recovery: re-walk the root, watch any directory that
// lacks a watch, and queue a synthetic Updated event for every entry, then
// flush through the debounce like any event. The stat cache keeps it cheap:
// a file whose stat is unchanged is not re-read. A file deleted while events
// were lost is not unbound by it: §10.2 seeds Updated events only.
func (w *watcher) rescan() {
	w.mu.Lock()
	defer w.mu.Unlock()
	_ = watchedWalk(w.root.FSRoot, func(path string, info os.FileInfo) error {
		if skip, ok := w.root.skipExcluded(path, info); ok {
			return skip
		}
		if info.IsDir() {
			if path != w.root.FSRoot && matchesExclude(info.Name(), w.root.Exclude) {
				return filepath.SkipDir
			}
			_ = w.fsw.Add(path)
		}
		if path == w.root.FSRoot || isModeProbe(path) {
			return nil
		}
		if !info.IsDir() && fileSkipped(info.Name(), w.root.Exclude, w.root.Include) {
			return nil
		}
		rel, err := filepath.Rel(w.root.FSRoot, path)
		if err != nil {
			return nil
		}
		if prev, ok := w.pending[rel]; ok {
			if next := coalesce(prev, fsUpdated); next != -1 {
				w.pending[rel] = next
			}
			return nil
		}
		w.pending[rel] = fsUpdated
		return nil
	})
	if len(w.pending) > 0 {
		w.armFlushLocked()
	}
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
	w.logf("host-filesystem: flush %d pending events", len(pending))

	b := w.binder()
	for relPath, evtType := range pending {
		treePath := w.root.Prefix + filepath.ToSlash(relPath)
		fsPath := filepath.Join(w.root.FSRoot, relPath)

		// F-1 as A14-2 widens it: nothing at or below a folder's .folder is
		// a file, and its .merge-rule is its rule record. Neither is ever
		// indexed from a disk, created or deleted there.
		if reservedInFolder(treePath) {
			continue
		}

		if evtType == fsDeleted {
			if err := b.remove(treePath); err != nil {
				w.logf("host-filesystem: watcher unbind error for %s: %v", treePath, err)
			}
			// L7: drop cache entry; the path no longer maps to a blob.
			if w.cache != nil {
				w.cache.Invalidate(fsPath)
			}
			// The directory it left may now be empty (A14-1).
			if parent := filepath.Dir(fsPath); parent != w.root.FSRoot && dirIsEmpty(w.root, parent) {
				if rel, err := filepath.Rel(w.root.FSRoot, parent); err == nil {
					if _, err := bindEmptyDir(b, w.root, w.root.Prefix+filepath.ToSlash(rel)); err != nil {
						w.logf("host-filesystem: watcher bind error for %s: %v", rel, err)
					}
				}
			}
			continue
		}

		// §8.3's parent-traversal defense — the same one the EXECUTE side
		// runs. A file appearing under a planted directory symlink resolves
		// outside the root and is refused here. The leaf is never followed:
		// a link is indexed as a link (A14-1), a file is read only after
		// Lstat says it is regular.
		if _, err := parentContained(w.root, fsPath, relPath); err != nil {
			w.logf("host-filesystem: watcher refusing %s: %v", fsPath, err)
			continue
		}
		info, err := os.Lstat(fsPath)
		if err != nil {
			// Deleted between event and flush.
			continue
		}

		switch {
		case info.Mode()&os.ModeSymlink != 0:
			target, err := os.Readlink(fsPath)
			if err != nil {
				w.logf("host-filesystem: watcher readlink error for %s: %v", fsPath, err)
				continue
			}
			if _, err := bindLink(b, w.root, treePath, []byte(target)); err != nil {
				w.logf("host-filesystem: watcher bind error for %s: %v", treePath, err)
			}
		case info.IsDir():
			if dirIsEmpty(w.root, fsPath) {
				if _, err := bindEmptyDir(b, w.root, treePath); err != nil {
					w.logf("host-filesystem: watcher bind error for %s: %v", treePath, err)
				}
			}
		case info.Mode().IsRegular():
			if _, err := bindFile(b, w.modes, w.root, w.fileSource(treePath, fsPath, info)); err != nil {
				// Watcher is a background goroutine — no caller to propagate
				// to. Loud log is the contract: the operator must see that
				// ingest state diverged from the filesystem. Per V7 §2688 the
				// binding did not commit.
				w.logf("host-filesystem: watcher bind error for %s: %v", treePath, err)
			}
		default:
			// A device, a FIFO or a socket: §2 cannot carry it.
			w.logf("host-filesystem: watcher skipping %s: not a file, a link or a directory", fsPath)
		}
	}
}

// fileSource is what the watcher knows of a regular file: L-2 over the bytes,
// the canonical blob built only if an entry is written (the stat cache's
// fast path first), and the disk's time as the declaration a bridge makes
// for bytes nobody else wrote. No media type: an extension guess is a host's
// display-time inference and never goes into a record that travels (F-2).
func (w *watcher) fileSource(treePath, fsPath string, info os.FileInfo) fileSource {
	return fileSource{
		treePath: treePath,
		fsPath:   fsPath,
		// L-2 (APP-CONVENTION-FILES F-3): bytes that hash, under the bound
		// blob's own chunking, to the content already bound here are not a
		// write. This is what stops a reverse write's own disk write, a touch
		// or a rescan from minting a new entry that would sync to every
		// replica.
		unchanged: unchangedOnDisk(w.cache, w.cs, w.li, treePath, fsPath),
		declared:  DeclarationData{ModifiedAt: diskModifiedAt(info)},
		blob: func() (hash.Hash, error) {
			// L7 §10.2 fast path: a fresh stat-cache entry at the canonical
			// chunking skips the read + chunk + put.
			if w.cache != nil {
				if bh, ok := w.cache.Lookup(fsPath, info, types.ChunkingFastCDC, types.DefaultChunkSize); ok {
					if _, held := w.cs.Get(bh); held {
						return bh, nil
					}
				}
			}
			rawBytes, err := os.ReadFile(fsPath)
			if err != nil {
				return hash.Hash{}, err
			}
			// CONTENT 3.9 §1.3 — the canonical blob (W6).
			bh, err := content.StoreCanonical(rawBytes, w.cs)
			if err != nil {
				return hash.Hash{}, err
			}
			if w.cache != nil {
				w.cache.Update(fsPath, info, bh, types.ChunkingFastCDC, types.DefaultChunkSize)
			}
			return bh, nil
		},
	}
}

// binder is the watcher's write road: its own-code index, each write under a
// fresh copy of its mutation context.
func (w *watcher) binder() binder {
	return binder{
		cs:  w.cs,
		li:  w.li,
		put: w.cs.Put,
		set: func(p string, h hash.Hash) error {
			if cw, ok := w.li.(store.ContextualWriter); ok && w.bgCtx != nil {
				_, err := cw.SetWithContext(p, h, w.writeCtx())
				return err
			}
			return w.li.Set(p, h)
		},
		remove: func(p string) error {
			if cw, ok := w.li.(store.ContextualWriter); ok && w.bgCtx != nil {
				_, _, _, err := cw.RemoveWithContext(p, w.writeCtx())
				return err
			}
			_, _, err := w.li.Remove(p)
			return err
		},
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
