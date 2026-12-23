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

	// owner is the handler whose disk-state record this watcher reads and
	// writes (diskstate.go). A watcher with none only adds, as §10.2's
	// rescan did before Am. 6.
	owner *Handler
	// halted is Am. 7 18.1: the directory at the root's path is not the one
	// configured, so nothing is bound or unbound. Guarded by mu.
	halted bool
	// full is §5.6's bound reached: the root stops reconciling until its
	// record has room again (pending.go). Guarded by mu.
	full bool
	// held is the current hold (18.2, 19.1), guarded by holdMu.
	holdMu sync.Mutex
	held   *heldSet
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
	var incomplete *walkIncomplete
	if errors.As(err, &incomplete) {
		// What could be read is watched; what could not is reported, and a
		// later rescan finds it when it can be read.
		if logger != nil {
			logger.Printf("host-filesystem: watching %s: %v", root.FSRoot, err)
		}
		err = nil
	}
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
	// A seed only adds, so an incomplete walk binds what it found; what it
	// could not read is logged, never dropped silently (arch -14-g §4 18.5).
	err := watchedWalk(dir, func(path string, info os.FileInfo) error {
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
	if err != nil {
		w.logf("host-filesystem: seeding %s: %v", dir, err)
	}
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
	var incomplete error
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			// An entry that vanished between its listing and its visit is
			// gone, which is what a walk reports anyway. Anything else (a
			// directory that cannot be read, a root that is not there) means
			// the walk did not see everything (Am. 7 18.5).
			if path == dir || !errors.Is(err, fs.ErrNotExist) {
				if incomplete == nil {
					incomplete = &walkIncomplete{path: path, err: err}
				}
			}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) && incomplete == nil {
				incomplete = &walkIncomplete{path: path, err: err}
			}
			return nil
		}
		return fn(path, info)
	})
	if err != nil {
		return err
	}
	if incomplete != nil {
		return incomplete
	}
	return nil
}

// walkIncomplete is a walk that went on past an entry it could not read: what
// it found is true, and what it did not find is no evidence of absence (Am. 7
// 18.5: a walk that fails anywhere unbinds nothing). A caller that only adds
// (a watch, a bind) may go on; one that would remove may not.
type walkIncomplete struct {
	path string
	err  error
}

func (e *walkIncomplete) Error() string {
	return "walk incomplete at " + e.path + ": " + e.err.Error()
}

func (e *walkIncomplete) Unwrap() error { return e.err }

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
	if w.halted {
		return
	}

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
// a file whose stat is unchanged is not re-read.
//
// With an owner it also reconciles the other way (Am. 6 17.1, HFS-14): a
// bound entry the walk did not find, positively gone, is unbound, under
// Am. 7: the root's identity is checked before the walk counts (18.1), a
// walk that fails anywhere unbinds nothing (18.5), and enough unbinds to
// hold wait for the owner (18.2, 19.1).
func (w *watcher) rescan() {
	if w.owner != nil {
		if errors.Is(checkRootIdentity(w.cs, w.li, w.root.Name, w.root.FSRoot), ErrRootIdentityChanged) {
			w.halt()
			return
		}
		w.mu.Lock()
		resumed := w.halted
		w.halted = false
		w.mu.Unlock()
		if resumed {
			w.logf("host-filesystem: root %q is the directory configured again: resuming", w.root.Name)
		}
		w.checkConfirm()
	}
	found := map[string]bool{}
	err := w.rescanWalk(found)
	if w.owner == nil {
		return
	}
	if err != nil {
		w.setError("rescan incomplete, nothing unbound: " + err.Error())
		return
	}
	w.reconcile(found)
}

// rescanLater runs a rescan on its own goroutine, counted so Stop waits for
// it, unless the watcher is stopping.
func (w *watcher) rescanLater() {
	w.mu.Lock()
	if w.stopped {
		w.mu.Unlock()
		return
	}
	w.running.Add(1)
	w.mu.Unlock()
	go func() {
		defer w.running.Done()
		w.logf("host-filesystem: a directory left %s with files bound beneath it: rescanning", w.root.FSRoot)
		w.rescan()
	}()
}

// rescanWalk is the rescan's walk: it queues what it finds, records each
// tree path in found, and returns the walk's error (walkIncomplete when it
// went on past something it could not read).
func (w *watcher) rescanWalk(found map[string]bool) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	err := watchedWalk(w.root.FSRoot, func(path string, info os.FileInfo) error {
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
		// §8.5a: found under its bound name; a name that is not UTF-8 is
		// bound under none (flush records it).
		if name, err := boundRel(rel); err == nil {
			found[w.root.Prefix+name] = true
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
	if err != nil {
		// Am. 7 18.5: an incomplete walk is no evidence of absence.
		w.logf("host-filesystem: rescan of %s: %v", w.root.FSRoot, err)
	}
	if len(w.pending) > 0 {
		w.armFlushLocked()
	}
	return err
}

// requeue queues rel for binding as a file the disk holds (Am. 7 18.3: a
// file a remote deletion left in place because it changed is bound again).
func (w *watcher) requeue(rel string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stopped {
		return
	}
	if prev, ok := w.pending[rel]; ok {
		if next := coalesce(prev, fsUpdated); next != -1 {
			w.pending[rel] = next
		}
	} else {
		w.pending[rel] = fsUpdated
	}
	w.armFlushLocked()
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
	halted := w.halted || w.full
	w.mu.Unlock()
	if halted {
		return
	}
	w.logf("host-filesystem: flush %d pending events", len(pending))

	b := w.binder()
	// A directory that left the root in one move (a rename out, or a removal
	// the OS reports once for the directory) names no file beneath it, and
	// the files bound there are gone with no event of their own. A rescan
	// finds them: its reconcile unbinds only what this peer saw on its disk
	// (A11-1), holds a mass unbind for the owner (Am. 7 18.2) and checks the
	// root's identity first (18.1), so nothing here unbinds by inference.
	subtreeGone := false
	defer func() {
		if subtreeGone && w.owner != nil {
			w.rescanLater()
		}
	}()
	for relPath, evtType := range pending {
		fsPath := filepath.Join(w.root.FSRoot, relPath)
		// §8.5a: the name relPath is bound under, if any (names.go).
		admit := w.admitName
		if evtType == fsDeleted {
			admit = w.releaseName
		}
		name, ok := admit(relPath)
		if !ok {
			continue
		}
		treePath := w.root.Prefix + name

		// F-1 as A14-2 widens it: nothing at or below a folder's .folder is
		// a file, and its .merge-rule is its rule record. Neither is ever
		// indexed from a disk, created or deleted there.
		if reservedInFolder(treePath) {
			continue
		}

		// §5.6: a path whose reverse write is pending is not a local change
		// in either direction; a disk that changed since raced the delivery
		// and is a conflict (pending.go).
		if w.owner != nil && w.owner.pendingHolds(w.root, treePath, fsPath) {
			continue
		}
		// A14-2: a disk that still holds what this peer last saw here, under
		// a tree that moved, is an incoming change this peer missed, never a
		// local one (reconcile_state.go).
		if w.owner != nil && w.owner.missedHolds(w.root, w.cs, w.li, treePath, fsPath) {
			continue
		}

		if evtType == fsDeleted {
			if err := b.remove(treePath); err != nil {
				w.logf("host-filesystem: watcher unbind error for %s: %v", treePath, err)
			}
			if !subtreeGone && len(w.li.List(treePath+"/")) > 0 {
				subtreeGone = true
			}
			w.forgetSeen(treePath)
			// L7: drop cache entry; the path no longer maps to a blob.
			if w.cache != nil {
				w.cache.Invalidate(fsPath)
			}
			// The directory it left may now be empty (A14-1).
			if parent := filepath.Dir(fsPath); parent != w.root.FSRoot && dirIsEmpty(w.root, parent) {
				if rel, err := filepath.Rel(w.root.FSRoot, parent); err == nil {
					if dirName, ok := w.admitName(rel); !ok {
						continue
					} else if _, err := bindEmptyDir(b, w.root, w.root.Prefix+dirName); err != nil {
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
			} else {
				w.sawBound(treePath)
			}
		case info.IsDir():
			if dirIsEmpty(w.root, fsPath) {
				if _, err := bindEmptyDir(b, w.root, treePath); err != nil {
					w.logf("host-filesystem: watcher bind error for %s: %v", treePath, err)
				} else {
					w.sawBound(treePath)
				}
			}
		case info.Mode().IsRegular():
			if _, err := bindFile(b, w.modes, w.root, w.fileSource(treePath, fsPath, info)); err != nil {
				// Watcher is a background goroutine — no caller to propagate
				// to. Loud log is the contract: the operator must see that
				// ingest state diverged from the filesystem. Per V7 §2688 the
				// binding did not commit.
				w.logf("host-filesystem: watcher bind error for %s: %v", treePath, err)
			} else {
				w.sawBound(treePath)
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

// sawBound records that the entity now bound at treePath is the one on this
// peer's disk: the watcher just bound it from the disk, or found the disk
// already matching it (L-2).
func (w *watcher) sawBound(treePath string) {
	if w.owner == nil {
		return
	}
	if h, ok := w.li.Get(treePath); ok {
		w.owner.evidence.saw(treePath, h)
	}
}

func (w *watcher) forgetSeen(treePath string) {
	if w.owner != nil {
		w.owner.evidence.forget(treePath)
	}
}

func (w *watcher) logf(format string, args ...any) {
	if w.logger != nil {
		w.logger.Printf(format, args...)
	}
}

// setFull records whether the root's disk-state record is at its bound
// (§5.6): while it is, nothing is bound or unbound.
func (w *watcher) setFull(full bool) {
	w.mu.Lock()
	w.full = full
	w.mu.Unlock()
}

func (w *watcher) isFull() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.full
}
