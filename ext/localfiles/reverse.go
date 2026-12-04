package localfiles

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/content"
	"go.entitychurch.org/entity-core-go/ext/content/chunker"
)

// StartReverseWrite begins processing tree change events to write files to disk (§5).
// This should be called after peer construction. The localPeerID is used to filter
// out events from remote peers (only local tree changes should write to disk).
func (h *Handler) StartReverseWrite(ctx context.Context, events <-chan store.TreeChangeEvent,
	cs store.ContentStore, li store.LocationIndex, localPeerID string) {
	h.mu.Lock()
	h.localNS = localPeerID
	h.mu.Unlock()

	go h.reverseWriteLoop(ctx, events, cs, li)
}

// reverseWriteLoop processes tree change events.
//
// Loop prevention is by CONTENT, not by a clock (workbench-go row 2). An
// earlier design dropped any event for a path written within a 5s window — but
// that discarded (never deferred) a genuine SECOND update to a path inside the
// window, so the tree and disk diverged permanently and silently, and it
// dropped a genuine DELETE inside the window for good. The authoritative echo
// guard is content-identity: reverseWrite skips only when the on-disk content
// already hashes to the incoming blob (currentDiskBlobHash == fileData.Content,
// recomputed at the incoming blob's chunk_size per §5.5 Amendment 3), and
// reverseDelete tolerates os.IsNotExist so an echoed delete is a no-op on its
// own terms. The clock could not tell an echo from a follow-up update; the
// content check can, and it is what actually closes the write/notify loop.
func (h *Handler) reverseWriteLoop(ctx context.Context, events <-chan store.TreeChangeEvent,
	cs store.ContentStore, li store.LocationIndex) {
	for {
		select {
		case <-ctx.Done():
			return
		case evt, ok := <-events:
			if !ok {
				return
			}

			peerID, barePath := store.SplitNamespace(evt.Path)

			// Only sync local tree to disk.
			if peerID != "" && peerID != h.localNS {
				continue
			}

			h.mu.Lock()
			root := h.findRootMapping(barePath)
			h.mu.Unlock()
			if root == nil {
				continue
			}
			if root.ReadOnly {
				continue
			}

			if strings.HasPrefix(barePath, "system/") {
				continue
			}

			if evt.ChangeType == store.ChangeDeleted {
				// Ungated: an echoed delete is definitionally "already absent
				// from disk" and reverseDelete swallows os.IsNotExist, so it is
				// a no-op; a genuine delete inside a burst now lands.
				h.reverseDelete(root, barePath)
				continue
			}

			ent, ok := cs.Get(evt.Hash)
			if !ok {
				continue
			}
			if ent.Type != TypeFile {
				continue
			}

			h.reverseWrite(root, barePath, ent, h.reverseAdmission(evt.Context, cs, li))
		}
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
	admit func(hash.Hash) (entity.Entity, bool)) {
	fileData, err := FileDataFromEntity(fileEntity)
	if err != nil {
		h.logf("localfiles: reverse write decode error for %s: %v", treePath, err)
		return
	}
	if fileData.Content.IsZero() {
		return
	}

	fsPath, _, err := resolveFSPath(root, treePath)
	if err != nil {
		h.logf("localfiles: reverse write resolve error for %s: %v", treePath, err)
		return
	}

	// §5.3 restructure: fetch incoming blob early so we can extract its
	// chunk_size for the §5.5 circuit-breaker recompute. A blob not
	// admitted (not held, or not readable by the writer) is a silent
	// return: reverse-write is event-driven, not request-shaped, so the
	// next event for the path retries once the bytes arrive.
	blobEnt, ok := admit(fileData.Content)
	if !ok {
		h.logf("localfiles: reverse write blob not admitted for %s (not held, or not readable by the writer — nothing written)", treePath)
		return
	}
	if blobEnt.Type != types.TypeContentBlob {
		return
	}
	var blobData types.ContentBlobData
	if err := ecf.Decode(blobEnt.Data, &blobData); err != nil {
		h.logf("localfiles: reverse write decode blob error for %s: %v", treePath, err)
		return
	}
	incomingChunkSize := blobData.ChunkSize
	if incomingChunkSize == 0 {
		// Defensive: a blob entity missing chunk_size falls back to the
		// handler's local default rather than producing a zero-chunk
		// rechunk. Legitimate v1.3+ blobs always carry chunk_size.
		incomingChunkSize = types.DefaultChunkSize
	}

	if currentHash, err := h.currentDiskBlobHash(fsPath, incomingChunkSize); err == nil {
		if currentHash == fileData.Content {
			return // already matches
		}
	}

	// A chunk is a hash the blob's author wrote, so it admits nothing by
	// riding inside an admitted blob (-L Amendment 5 item 4): each one is
	// admitted on its own, all of them before the file is touched.
	// Each is re-read through admit while streaming, so no chunk is held
	// in memory past its write.
	for _, c := range blobData.Chunks {
		ce, ok := admit(c)
		if !ok || ce.Type != types.TypeContentChunk {
			h.logf("localfiles: reverse write chunk not admitted for %s (nothing written)", treePath)
			return
		}
	}

	if err := os.MkdirAll(filepath.Dir(fsPath), 0755); err != nil {
		h.logf("localfiles: reverse write mkdir error: %v", err)
		return
	}

	// Stream chunks directly to the temp file rather than materializing
	// the full payload buffer. For 64 MiB+ content this drops peak heap
	// from ~2× file size (chunks in store + reassembled buffer) to
	// ~1× + one chunk in flight — addresses workbench's Stage 3 Case 5
	// heap delta observation and satisfies CONTENT v3.6 §7.2 streaming
	// reassembly SHOULD ≥ 64 MiB.
	if err := streamReassembleToFile(admit, blobEnt, fsPath); err != nil {
		h.logf("localfiles: reverse write error for %s: %v", fsPath, err)
		return
	}
	// L7: cache the newly-written file's stat → blob_hash so the next
	// circuit-breaker check hits the cache and skips the full rechunk.
	// Per §5.5 the cache records the chunk_size used so a future cache
	// hit only fires when the incoming blob's chunk_size matches.
	if info, err := os.Stat(fsPath); err == nil {
		h.statCache.Update(fsPath, info, fileData.Content, incomingChunkSize)
	}
}

// reverseDelete removes a file from the filesystem (§5.4).
func (h *Handler) reverseDelete(root *RootMapping, treePath string) {
	fsPath, _, err := resolveFSPath(root, treePath)
	if err != nil {
		h.logf("localfiles: reverse delete resolve error for %s: %v", treePath, err)
		return
	}

	if err := os.Remove(fsPath); err != nil && !os.IsNotExist(err) {
		h.logf("localfiles: reverse delete error for %s: %v", fsPath, err)
	}
	// L7: drop the cache entry — the path no longer maps to a blob_hash.
	h.statCache.Invalidate(fsPath)
}

// currentDiskBlobHash returns the blob_hash for the on-disk file,
// consulting the L7 stat-cache before falling back to a full FastCDC
// rechunk. Used by reverseWrite as the loop-prevention circuit breaker:
// if the on-disk content would hash to the same blob, the write is a
// no-op. Cache hits skip the read + chunk entirely (single stat
// syscall); cache misses do the full rechunk and update the cache.
//
// Per DOMAIN-LOCAL-FILES v1.3 Amendment 3 §5.5 (chunk_size MUST), the
// chunk_size is the incoming blob's chunk_size field — NOT the local
// default. The cache only returns a hit when the cached chunk_size
// matches the requested chunk_size; otherwise the cached value would
// be computed under a different chunking and would mismatch the
// incoming blob's hash even on identical content.
func (h *Handler) currentDiskBlobHash(fsPath string, chunkSize uint64) (hash.Hash, error) {
	info, statErr := os.Stat(fsPath)
	if statErr != nil {
		return hash.Hash{}, statErr
	}
	if bh, ok := h.statCache.Lookup(fsPath, info, chunkSize); ok {
		return bh, nil
	}
	bh, err := computeBlobHashFromDisk(fsPath, chunkSize)
	if err != nil {
		return hash.Hash{}, err
	}
	h.statCache.Update(fsPath, info, bh, chunkSize)
	return bh, nil
}

// computeBlobHashFromDisk is the cache-miss path: read + FastCDC chunk
// + BuildBlob at the specified chunk_size, returning the blob entity
// hash. The chunk_size MUST be the incoming blob's chunk_size per
// DOMAIN-LOCAL-FILES v1.3 Amendment 3 §5.5; same algorithm as v1.2 but
// parameterized.
func computeBlobHashFromDisk(fsPath string, chunkSize uint64) (hash.Hash, error) {
	rawBytes, err := os.ReadFile(fsPath)
	if err != nil {
		return hash.Hash{}, err
	}
	ranges := chunker.ChunkFastCDC(rawBytes, chunkSize)
	blobEnt, _, err := content.BuildBlob(rawBytes, ranges, types.ChunkingFastCDC, chunkSize)
	if err != nil {
		return hash.Hash{}, err
	}
	return blobEnt.ContentHash, nil
}
