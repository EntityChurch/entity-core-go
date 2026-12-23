package hostfilesystem

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/content"
)

// StartReverseWrite begins processing tree change events to write files to disk (§5).
// This should be called after peer construction. The localPeerID is used to filter
// out events from remote peers (only local tree changes should write to disk).
func (h *Handler) StartReverseWrite(ctx context.Context, events <-chan store.TreeChangeEvent,
	cs store.ContentStore, li store.LocationIndex, localPeerID string) {
	ctx, cancel := context.WithCancel(ctx)
	h.mu.Lock()
	h.localNS = localPeerID
	h.stopReverse = cancel
	h.reverseCS, h.reverseLI = cs, li
	h.mu.Unlock()

	h.reversing.Add(1)
	go func() {
		defer h.reversing.Done()
		h.reverseWriteLoop(ctx, events, cs, li)
	}()
}

// reverseWriteLoop processes tree change events.
//
// Loop prevention is by CONTENT, not by a clock (workbench-go row 2). An
// earlier design dropped any event for a path written within a 5s window — but
// that discarded (never deferred) a genuine SECOND update to a path inside the
// window, so the tree and disk diverged permanently and silently, and it
// dropped a genuine DELETE inside the window for good. The authoritative echo
// guard is content-identity: reverseWrite skips only when the on-disk content
// already hashes to the incoming blob (currentDiskBlobHash == blobHash,
// recomputed at the incoming blob's chunk_size per §5.5 Amendment 3), and
// reverseDelete tolerates os.IsNotExist so an echoed delete is a no-op on its
// own terms. The clock could not tell an echo from a follow-up update; the
// content check can, and it is what actually closes the write/notify loop.
func (h *Handler) reverseWriteLoop(ctx context.Context, events <-chan store.TreeChangeEvent,
	cs store.ContentStore, li store.LocationIndex) {
	kick := h.kickChan()
	var quiet reconcileWindow
	defer quiet.stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-kick:
			// §5.3: bytes a pending write waits for arrived (pending.go).
			h.drainArrived(cs, li)
		case evt, ok := <-events:
			if !ok {
				return
			}
			h.handleTreeEvent(evt, cs, li)
		case <-quiet.fired():
			// A14-2: a detected drop, once the queue has stayed empty, or
			// at the bound whatever is queued.
			queued := len(events)
			if quiet.forced() {
				queued = 0
			}
			quiet.clear()
			h.reconcileIfLost(queued)
		}
		if h.lostEvents.Load() {
			quiet.arm()
		}
	}
}

// handleTreeEvent is one tree change event in the reverse-write loop.
func (h *Handler) handleTreeEvent(evt store.TreeChangeEvent, cs store.ContentStore, li store.LocationIndex) {
	peerID, barePath := store.SplitNamespace(evt.Path)

	// Only sync local tree to disk.
	if peerID != "" && peerID != h.localNS {
		return
	}

	// A binding in system/content is the admission's second arm:
	// a pending write may have been waiting for it (§5.3).
	if strings.HasPrefix(barePath, contentNamespace+"/") {
		if evt.ChangeType != store.ChangeDeleted {
			h.noteContentBinding(barePath)
		}
		return
	}

	// A root's configuration unbound is the root unconfigured
	// (Am. 12 A12-1): its projection stays bound.
	if rest, ok := strings.CutPrefix(barePath, configPathPrefix); ok && !strings.Contains(rest, "/") {
		if evt.ChangeType == store.ChangeDeleted && !li.Has(barePath) {
			h.unconfigure(rest)
		}
		return
	}

	// A write to a watcher's configuration may be the owner naming
	// the current hold (Am. 8 19.1).
	if rest, ok := strings.CutPrefix(barePath, watchPathPrefix); ok && !strings.Contains(rest, "/") {
		h.mu.Lock()
		w := h.watchers[rest]
		h.mu.Unlock()
		if w != nil {
			w.checkConfirm()
		}
		return
	}

	h.mu.Lock()
	root := h.findRootMapping(barePath, h.localNS)
	h.mu.Unlock()
	if root == nil {
		return
	}
	if root.ReadOnly {
		return
	}

	if strings.HasPrefix(barePath, "system/") {
		return
	}
	// A folder's .folder and .merge-rule are never written to a disk
	// (F-1 as A14-2 widens it; REVISION DRAFT 2 R-4).
	if reservedInFolder(barePath) {
		return
	}

	// §5.6: a pending write clears when its path changes again or
	// is unbound.
	if rec, ok := h.pendingFor(root.Name, barePath); ok && (evt.ChangeType == store.ChangeDeleted || rec.Entity != evt.Hash) {
		h.clearPending(root, barePath)
	}

	if evt.ChangeType == store.ChangeDeleted {
		// Ungated: an echoed delete is definitionally "already absent
		// from disk", a no-op; a genuine delete inside a burst lands.
		// It never unlinks (Am. 7 18.3): reverseDelete moves the file
		// to the trash only when the disk holds what was deleted.
		h.reverseDelete(root, barePath, cs, evt.PreviousHash)
		return
	}

	ent, ok := cs.Get(evt.Hash)
	if !ok {
		return
	}
	be, ok := readEntry(ent)
	if !ok {
		return
	}
	// The reverse write materializes all three entries (FILES
	// A14-6): a file with its flag, a link as written, an empty
	// directory.
	switch be.kind {
	case entryFile, entryLegacy:
		h.reverseWrite(root, barePath, ent, h.reverseAdmission(evt.Context, cs, li), cs)
	case entryLink:
		h.reverseLink(root, barePath, be.target)
		h.sawIfOnDisk(root, barePath, evt.Hash, os.ModeSymlink)
	case entryDir:
		h.reverseDir(root, barePath)
		h.sawIfOnDisk(root, barePath, evt.Hash, os.ModeDir)
	}
}

// reverseAdmission is binding-admission Amendment 4 (§16.1) for the reverse
// write: a tree write that binds a file entity under a mapped prefix names a
// blob, and its chunks, by hash, and writing those bytes to disk is a read of
// this peer's store on the writer's behalf. So a hash is admitted only for
// the principal whose tree write placed the binding (core -L Amendment 5
// item 3), exactly as the content-mode write admits it (admitContentBlob):
//
//	(a) supplied in that write's `included`, by recomputed hash, or
//	(b) bound at {system/content}/{hex(H)} with that principal's `get` of the
//	    leaf passing in system/content's frame.
//
// That this peer HOLDS the hash admits it for no one. A write whose writer is
// unknown (no mutation context, or one that names no principal) admits
// nothing: the file is not written, and the next event for the path retries.
// The §16.1 own-record arm (a chunk this handler's own record references in
// the same root) is not built; without it the rule still fails closed.
func (h *Handler) reverseAdmission(mc *store.MutationContext, cs store.ContentStore, li store.LocationIndex) func(hash.Hash) (entity.Entity, bool) {
	return func(hh hash.Hash) (entity.Entity, bool) {
		if mc == nil || hh.IsZero() {
			return entity.Entity{}, false
		}
		if mc.Supplied != nil {
			if e, ok := mc.Supplied(hh); ok {
				return e, true
			}
		}
		if mc.PrincipalMay == nil || li == nil {
			return entity.Entity{}, false
		}
		leaf := content.BindingPath(contentNamespace, hh)
		// The principal is asked BEFORE the binding is looked up, as
		// content.Readable does (A-67 §15.6).
		if !mc.PrincipalMay("system/content", "get", leaf) {
			return entity.Entity{}, false
		}
		h.mu.Lock()
		ns := h.localNS
		h.mu.Unlock()
		bound, held := li.Get(store.QualifyPath(ns, leaf))
		if !held || bound != hh {
			return entity.Entity{}, false
		}
		return cs.Get(hh)
	}
}

// reverseWrite resolves the file entity's blob through admit and writes the
// reassembled bytes to disk (§5.3). Skips when the on-disk content already
// matches the blob hash — the circuit breaker for write/notify loops.
//
// Every hash is read through admit (reverseAdmission), never from the store
// directly: the blob first, then every chunk it lists, all before anything
// is written. Anything not admitted writes nothing.
//
// Per DOMAIN-LOCAL-FILES v1.3 Amendment 3 (§5.5 chunk_size MUST): the
// circuit-breaker recompute MUST use the incoming blob's chunk_size
// field, not the local default. Mixed-default peers exchanging content
// would otherwise spuriously trigger rewrites (e.g., a 1 MiB peer
// recomputing a 4 MiB peer's content at 1 MiB → different hash →
// "diverges" verdict on identical content). Spec restructure: fetch
// blob early, extract chunk_size, pass through to circuit breaker.
func (h *Handler) reverseWrite(root *RootMapping, treePath string, fileEntity entity.Entity,
	admit func(hash.Hash) (entity.Entity, bool), cs store.ContentStore) {
	// The bound entry is a file-bundle file (A14-1); a pre-A14 record is
	// read too, never bound by this handler, and written keeping the disk's
	// mode, since it carries no flag.
	be, ok := readEntry(fileEntity)
	if !ok || (be.kind != entryFile && be.kind != entryLegacy) {
		h.logf("host-filesystem: reverse write: %s binds no readable file record", treePath)
		return
	}
	blobHash := be.content

	// The leaf is never followed: whatever sits there is replaced by the
	// rename (a link a sync bound earlier included), and read only if it is
	// a regular file.
	fsPath, _, err := resolveFSPathNoFollow(root, h.localNS, treePath)
	if err != nil {
		h.logf("host-filesystem: reverse write resolve error for %s: %v", treePath, err)
		return
	}

	// §5.3 restructure: fetch incoming blob early so we can extract its
	// chunk_size for the §5.5 circuit-breaker recompute. A blob not
	// admitted (not held, or not readable by the writer yet) makes the
	// write pending (pending.go): it runs when the blob arrives.
	blobEnt, ok := admit(blobHash)
	if !ok {
		// A write the disk already holds is no write, and never pending: the
		// handler's own write and the watcher's binding come back here as
		// tree events whose context names no principal the admission reads.
		if h.diskHolds(treePath, fsPath, fileEntity.ContentHash, blobHash) {
			h.clearPending(root, treePath)
			return
		}
		h.logf("host-filesystem: reverse write for %s pending: its blob is not held, or not admitted for its writer, yet (§5.3)", treePath)
		h.recordPending(root, treePath, fileEntity.ContentHash, fsPath, admit, []hash.Hash{blobHash}, cs, "")
		return
	}
	if blobEnt.Type != types.TypeContentBlob {
		return
	}
	// CONTENT 3.9 §2.1: a malformed blob is not reassembled. Nothing is
	// written; there are no bytes this blob names that a reader may trust.
	blobData, err := content.DecodeWellFormed(blobEnt)
	if err != nil {
		h.logf("host-filesystem: reverse write blob for %s is not usable (nothing written): %v", treePath, err)
		return
	}
	incomingChunkSize := blobData.ChunkSize
	if incomingChunkSize == 0 {
		// Defensive: a blob entity missing chunk_size falls back to the
		// handler's local default rather than producing a zero-chunk
		// rechunk. Legitimate v1.3+ blobs always carry chunk_size.
		incomingChunkSize = types.DefaultChunkSize
	}

	mode := modeToKeep(fsPath)
	if be.kind == entryFile {
		mode = fileMode(mode, be.executable)
	}
	if info, err := os.Lstat(fsPath); err == nil && info.Mode().IsRegular() {
		if currentHash, err := h.currentDiskBlobHash(fsPath, blobData.Chunking, incomingChunkSize); err == nil && currentHash == blobHash {
			// The bytes already match; only the flag may differ.
			if info.Mode().Perm() != mode {
				if err := os.Chmod(fsPath, mode); err != nil {
					h.logf("host-filesystem: reverse write chmod error for %s: %v", fsPath, err)
				}
			}
			h.evidence.saw(treePath, fileEntity.ContentHash)
			h.clearPending(root, treePath)
			return
		}
	}

	// §5.6: a pending write whose disk changed since it was recorded raced
	// a local change. Both are kept; this write is not applied.
	if rec, ok := h.pendingFor(root.Name, treePath); ok && rec.Entity == fileEntity.ContentHash {
		if rec.Conflict || !h.diskMatchesPending(fsPath, rec) {
			h.markConflict(root, treePath)
			return
		}
	}

	// A chunk is a hash the blob's author wrote, so it admits nothing by
	// riding inside an admitted blob (-L Amendment 5 item 4): each one is
	// admitted on its own, all of them before the file is touched.
	// Each is re-read through admit while streaming, so no chunk is held
	// in memory past its write.
	// A chunk not admitted yet makes the write pending for every such chunk.
	var waiting []hash.Hash
	for _, c := range blobData.Chunks {
		ce, ok := admit(c)
		if !ok {
			waiting = append(waiting, c)
			continue
		}
		if ce.Type != types.TypeContentChunk {
			h.logf("host-filesystem: reverse write for %s: the blob lists a hash that is not a chunk (nothing written)", treePath)
			return
		}
	}
	if len(waiting) > 0 {
		h.logf("host-filesystem: reverse write for %s pending: %d chunk(s) not held, or not admitted for its writer, yet (§5.3)", treePath, len(waiting))
		h.recordPending(root, treePath, fileEntity.ContentHash, fsPath, admit, waiting, cs, "")
		return
	}

	if err := os.MkdirAll(filepath.Dir(fsPath), 0755); err != nil {
		h.logf("host-filesystem: reverse write for %s refused, pending (§5.3): mkdir: %v", treePath, err)
		h.recordPending(root, treePath, fileEntity.ContentHash, fsPath, admit, nil, cs, refusalCode(err))
		return
	}

	// Stream chunks directly to the temp file rather than materializing
	// the full payload buffer. For 64 MiB+ content this drops peak heap
	// from ~2× file size (chunks in store + reassembled buffer) to
	// ~1× + one chunk in flight — addresses workbench's Stage 3 Case 5
	// heap delta observation and satisfies CONTENT v3.6 §7.2 streaming
	// reassembly SHOULD ≥ 64 MiB.
	if err := streamReassembleToFileMode(admit, blobEnt, fsPath, mode); err != nil {
		h.logf("host-filesystem: reverse write for %s refused, pending (§5.3): %v", treePath, err)
		h.recordPending(root, treePath, fileEntity.ContentHash, fsPath, admit, nil, cs, refusalCode(err))
		return
	}
	// L7: cache the newly-written file's stat → blob_hash so the next
	// circuit-breaker check hits the cache and skips the full rechunk.
	// Per §5.5 the cache records the chunk_size used so a future cache
	// hit only fires when the incoming blob's chunk_size matches.
	if info, err := os.Stat(fsPath); err == nil {
		h.statCache.Update(fsPath, info, blobHash, blobData.Chunking, incomingChunkSize)
	}
	// The write landed: this entity is on this peer's disk (diskstate.go).
	h.evidence.saw(treePath, fileEntity.ContentHash)
	h.clearPending(root, treePath)
}

// reverseLink writes a link entry to disk as written (FILES A14-6): its
// target, never resolved or followed, created beside the path and renamed
// over it, so the path never shows a half-written state. A link that
// already holds the target is left alone.
func (h *Handler) reverseLink(root *RootMapping, treePath string, target []byte) {
	fsPath, _, err := resolveFSPathNoFollow(root, h.localNS, treePath)
	if err != nil {
		h.logf("host-filesystem: reverse link resolve error for %s: %v", treePath, err)
		return
	}
	if info, err := os.Lstat(fsPath); err == nil && info.Mode()&os.ModeSymlink != 0 {
		if cur, err := os.Readlink(fsPath); err == nil && cur == string(target) {
			return
		}
	}
	if err := os.MkdirAll(filepath.Dir(fsPath), 0755); err != nil {
		h.logf("host-filesystem: reverse link mkdir error: %v", err)
		return
	}
	tmp := filepath.Join(filepath.Dir(fsPath), "."+filepath.Base(fsPath)+".link.tmp")
	_ = os.Remove(tmp)
	if err := os.Symlink(string(target), tmp); err != nil {
		h.logf("host-filesystem: reverse link error for %s: %v", fsPath, err)
		return
	}
	if err := os.Rename(tmp, fsPath); err != nil {
		_ = os.Remove(tmp)
		h.logf("host-filesystem: reverse link rename error for %s: %v", fsPath, err)
		return
	}
	h.statCache.Invalidate(fsPath)
}

// reverseDir writes an empty directory entry to disk (FILES A14-6).
func (h *Handler) reverseDir(root *RootMapping, treePath string) {
	fsPath, _, err := resolveFSPathNoFollow(root, h.localNS, treePath)
	if err != nil {
		h.logf("host-filesystem: reverse dir resolve error for %s: %v", treePath, err)
		return
	}
	if info, err := os.Lstat(fsPath); err == nil && info.IsDir() {
		return
	}
	if err := os.MkdirAll(fsPath, 0755); err != nil {
		h.logf("host-filesystem: reverse dir error for %s: %v", fsPath, err)
	}
}

// reverseDelete applies a deletion that arrived from the tree (§5.4 as
// HOST-FILESYSTEM Am. 7 18.3 amends it). It never unlinks a file or link: a
// deletion is the one reverse write the tree cannot rebuild, and the bytes may
// be held nowhere else. When the disk holds what the tree deleted (previous,
// compared by content), the file moves to the root's trash. When it does not
// (a local change that raced the deletion, or a deleted entity this peer
// cannot read), the file stays, the conflict is logged on its path (§5.6),
// and the watcher binds it again. An empty directory holds no bytes and is
// removed as before; one that is no longer empty is left.
func (h *Handler) reverseDelete(root *RootMapping, treePath string, cs store.ContentStore, previous hash.Hash) {
	if reservedInFolder(treePath) {
		return
	}
	// The tree no longer binds the path, whatever happens to the file.
	h.evidence.forget(treePath)
	fsPath, _, err := resolveFSPathNoFollow(root, h.localNS, treePath)
	if err != nil {
		h.logf("host-filesystem: reverse delete resolve error for %s: %v", treePath, err)
		return
	}
	defer h.statCache.Invalidate(fsPath)
	info, err := os.Lstat(fsPath)
	if err != nil {
		if !os.IsNotExist(err) {
			h.logf("host-filesystem: reverse delete stat error for %s: %v", fsPath, err)
		}
		return
	}
	if info.IsDir() {
		// A directory entry unbound because a path was bound below it leaves
		// a directory that is no longer empty: nothing to remove.
		if !dirIsEmpty(root, fsPath) {
			return
		}
		if err := os.Remove(fsPath); err != nil && !os.IsNotExist(err) {
			h.logf("host-filesystem: reverse delete error for %s: %v", fsPath, err)
		}
		return
	}
	rel, err := filepath.Rel(root.FSRoot, fsPath)
	if err != nil {
		return
	}
	if !h.diskHoldsDeleted(cs, info, fsPath, previous) {
		h.logf("host-filesystem: conflict at %s: the disk no longer holds what was deleted there; kept, and bound again (Am. 7 18.3)", treePath)
		h.rebind(root, rel)
		return
	}
	dest, err := h.moveToTrash(root, filepath.ToSlash(rel), fsPath)
	if err != nil {
		h.logf("host-filesystem: reverse delete of %s not applied, the file is kept: %v", fsPath, err)
		return
	}
	h.logf("host-filesystem: reverse delete: %s moved to %s", treePath, dest)
	h.pruneEmptyParents(root, fsPath)
}

// pruneEmptyParents removes the directories a reverse delete left empty, up
// to the root, while the tree binds nothing at or below each (found by
// disk-sync bulk: a directory whose every file was deleted elsewhere stayed
// on this disk, and the watcher bound it as an empty directory the sender's
// tree never had, so the next commit here brought it back there). A removal
// is an rmdir: it fails, and the walk stops, at a directory holding anything.
func (h *Handler) pruneEmptyParents(root *RootMapping, fsPath string) {
	h.mu.Lock()
	li := h.reverseLI
	h.mu.Unlock()
	if li == nil {
		return
	}
	for dir := filepath.Dir(fsPath); dir != root.FSRoot; dir = filepath.Dir(dir) {
		rel, err := filepath.Rel(root.FSRoot, dir)
		if err != nil || rel == "." || strings.HasPrefix(rel, "..") || !dirIsEmpty(root, dir) {
			return
		}
		treeDir := root.Prefix + filepath.ToSlash(rel)
		if li.Has(treeDir) || len(li.List(treeDir+"/")) > 0 {
			return // the tree still holds it: an empty directory, or a path below
		}
		if err := os.Remove(dir); err != nil {
			return
		}
	}
}

// rebind queues rel, beneath root, for the root's watcher to bind again: a
// file the tree deleted that the disk still holds changed.
func (h *Handler) rebind(root *RootMapping, rel string) {
	h.mu.Lock()
	w := h.watchers[root.Name]
	h.mu.Unlock()
	if w != nil {
		w.requeue(rel)
	}
}

// currentDiskBlobHash returns the blob_hash for the on-disk file under the
// given chunking, consulting the L7 stat-cache before falling back to a
// rechunk. Used by reverseWrite as the loop-prevention circuit breaker: if the
// on-disk content would hash to the same blob, the write is a no-op.
//
// Per DOMAIN-LOCAL-FILES v1.3 Amendment 3 §5.5 (chunk_size MUST) and
// APP-CONVENTION-FILES F-3, the chunking and chunk_size are the incoming
// blob's own — NOT the local default — or identical content hashes apart.
func (h *Handler) currentDiskBlobHash(fsPath string, chunking, chunkSize uint64) (hash.Hash, error) {
	return diskBlobHash(h.statCache, fsPath, chunking, chunkSize)
}

// sawIfOnDisk records hh as seen on this peer's disk at treePath when the
// disk now holds an entry of that kind there: a reverse link or directory
// write that landed (diskstate.go).
func (h *Handler) sawIfOnDisk(root *RootMapping, treePath string, hh hash.Hash, kind os.FileMode) {
	rel, ok := root.below(h.localNS, treePath)
	if !ok {
		return
	}
	diskRelative, err := root.diskRel(rel)
	if err != nil {
		return
	}
	if info, err := os.Lstat(filepath.Join(root.FSRoot, diskRelative)); err == nil && info.Mode()&kind != 0 {
		h.evidence.saw(treePath, hh)
	}
}

// diskHolds is whether the disk at fsPath already holds the file entity ent,
// whose blob is blobHash: this peer saw ent on its disk at treePath, or the
// disk's bytes chunk to blobHash at this peer's own chunking, which is how
// its own writes and its watcher cut them.
func (h *Handler) diskHolds(treePath, fsPath string, ent, blobHash hash.Hash) bool {
	info, err := os.Lstat(fsPath)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	if seen, ok := h.evidence.seenAs(treePath); ok && seen == ent {
		return true
	}
	cur, err := h.currentDiskBlobHash(fsPath, types.ChunkingFastCDC, types.DefaultChunkSize)
	return err == nil && cur == blobHash
}
