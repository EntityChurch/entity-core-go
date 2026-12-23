package hostfilesystem

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/content"
)

// handleRead reads a file from the filesystem, stores it in the tree, and returns it (§4.1).
func (h *Handler) handleRead(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	treePath, err := extractResourcePath(hctx)
	if err != nil {
		return handler.NewErrorResponse(400, "invalid_resource", err.Error())
	}

	h.mu.Lock()
	root := h.findRootMapping(treePath, string(hctx.LocalPeerID))
	h.mu.Unlock()
	if root == nil {
		return handler.NewErrorResponse(404, "root_mapping_not_found", "no root mapping for path: "+treePath)
	}

	fsPath, relativePath, err := resolveFSPath(root, string(hctx.LocalPeerID), treePath)
	if err != nil {
		return resolveRefusal(err)
	}
	if reservedInFolder(treePath) {
		return handler.NewErrorResponse(400, "invalid_params", "a folder's .folder and .merge-rule are not files (APP-CONVENTION-FILES F-1, A14-2)")
	}

	info, err := os.Stat(fsPath)
	if os.IsNotExist(err) {
		return handler.NewErrorResponse(404, "file_not_found", "file not found: "+relativePath)
	}
	if err != nil {
		return handler.NewErrorResponse(500, "io_error", "stat: "+err.Error())
	}
	if info.IsDir() {
		return handler.NewErrorResponse(400, "use_list_for_directories", "use list operation for directories")
	}

	rawBytes, err := os.ReadFile(fsPath)
	if err != nil {
		return handler.NewErrorResponse(500, "io_error", "read: "+err.Error())
	}

	// CONTENT 3.9 §1.3 — the canonical blob (one chunker, sizes recorded).
	// BuildCanonical returns chunk entities by reference so we can compose
	// the §4.3 inline-include map below without re-decoding the blob.
	blobEnt, chunkEntities, err := content.BuildCanonical(rawBytes)
	if err != nil {
		return handler.NewErrorResponse(500, "internal_error", "build blob: "+err.Error())
	}
	for _, c := range chunkEntities {
		if _, err := hctx.Store.Put(c); err != nil {
			return handler.NewErrorResponse(500, "internal_error", "store chunk: "+err.Error())
		}
	}
	blobHash, err := hctx.Store.Put(blobEnt)
	if err != nil {
		return handler.NewErrorResponse(500, "internal_error", "store blob: "+err.Error())
	}

	modTime := uint64(info.ModTime().UnixMilli())
	fileData := FileData{
		Path:       relativePath,
		Size:       uint64(info.Size()),
		ModifiedAt: &modTime,
		Content:    blobHash,
		MediaType:  guessMediaType(relativePath),
	}
	fileEntity, err := fileData.ToEntity()
	if err != nil {
		return handler.NewErrorResponse(500, "internal_error", "create file entity: "+err.Error())
	}

	// FILES A14-1: the result above is host/filesystem/file and is never bound;
	// the path binds a file-bundle entry. F-3: an unchanged entry (bytes and
	// flag) is not a write, so a read of an unchanged file binds nothing.
	src := fileSource{
		treePath:  treePath,
		fsPath:    fsPath,
		unchanged: unchangedBytes(store.DurableContent(hctx.Store), store.DurableIndex(hctx.LocationIndex), treePath, rawBytes, blobHash),
		blob:      func() (hash.Hash, error) { return blobHash, nil },
		declared:  DeclarationData{ModifiedAt: diskModifiedAt(info)},
	}
	if _, err := bindFile(hctxBinder(hctx, "read"), h.modes, root, src); err != nil {
		return handler.NewErrorResponse(500, "storage_error", "bind file entry: "+err.Error())
	}

	// DOMAIN-LOCAL-FILES v1.3 §10.5 V3 — when the root is configured with
	// publish_descriptors=true, every successful read also publishes a
	// system/content/descriptor entity for the blob at the §5.3 dual-level
	// invariant-pointer path
	// /{local_peer_id}/system/content/descriptor/{B_hex}/{D_hex}, so cohort
	// consumers can dereference media-type/name metadata for the blob
	// without re-reading the file. Failures are logged but do not fault the
	// read — the file entity is the load-bearing result.
	if root.PublishDescriptors {
		mediaType := fileData.MediaType
		if mediaType == nil {
			fallback := "application/octet-stream"
			mediaType = &fallback
		}
		descriptor := types.ContentDescriptorData{
			Content:   blobHash,
			MediaType: mediaType,
		}
		if descEnt, err := descriptor.ToEntity(); err == nil {
			if _, err := content.PublishDescriptor(hctx.LocalPeerID, descEnt, hctx.Store, hctx.LocationIndex); err != nil {
				h.logf("publish_descriptors: %s: %v", treePath, err)
			}
		}
	}

	// CONTENT §4.3 inline-include: always include the blob; include the
	// chunks too when total_size ≤ INLINE_THRESHOLD (64 KiB).
	included := map[hash.Hash]entity.Entity{blobHash: blobEnt}
	if uint64(len(rawBytes)) <= types.InlineThreshold {
		for _, c := range chunkEntities {
			included[c.ContentHash] = c
		}
	}

	return &handler.Response{Status: 200, Result: fileEntity, Included: included}, nil
}

// handleWrite writes content to the filesystem and updates the tree
// (v1.2 §5.4). Two input modes: Bytes (raw payload — handler chunks
// via FastCDC) or Content (existing blob hash — first-class dedup
// write; reassemble from chunks already in the content store).
func (h *Handler) handleWrite(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	treePath, err := extractResourcePath(hctx)
	if err != nil {
		return handler.NewErrorResponse(400, "invalid_resource", err.Error())
	}

	h.mu.Lock()
	root := h.findRootMapping(treePath, string(hctx.LocalPeerID))
	h.mu.Unlock()
	if root == nil {
		return handler.NewErrorResponse(404, "root_mapping_not_found", "no root mapping for path: "+treePath)
	}
	if root.ReadOnly {
		return handler.NewErrorResponse(403, "read_only_root", "root mapping is read-only")
	}

	fsPath, relativePath, err := resolveFSPath(root, string(hctx.LocalPeerID), treePath)
	if err != nil {
		return resolveRefusal(err)
	}
	if reservedInFolder(treePath) {
		return handler.NewErrorResponse(400, "invalid_params", "a folder's .folder and .merge-rule are not files (APP-CONVENTION-FILES F-1, A14-2)")
	}

	params, err := WriteRequestDataFromEntity(req.Params)
	if err != nil {
		return handler.NewErrorResponse(400, "invalid_params", "decode write request: "+err.Error())
	}

	// Presence, not non-emptiness — an empty byte slice is a valid
	// zero-length write. CBOR omitempty makes absent fields decode to
	// nil; present-but-empty decodes to []byte{} (length 0, non-nil).
	// Per Rust N-2 / 3-of-3 latent bug surfaced in the cycle.
	hasBytes := params.Bytes != nil
	hasContent := params.Content != nil
	// DOMAIN-LOCAL-FILES v1.4 §3.2 / Appendix A: the discriminator is the
	// code, never a label in the message (EXTENSION-CONTENT Appendix A is
	// the authority for both spellings).
	if hasBytes && hasContent {
		return handler.NewErrorResponse(400, "ambiguous_input", "specify bytes or content, not both")
	}
	if !hasBytes && !hasContent {
		return handler.NewErrorResponse(400, "missing_input", "specify bytes or content")
	}

	var (
		rawBytes      []byte
		blobHash      hash.Hash
		blobEnt       entity.Entity
		chunkEntities []entity.Entity
	)

	if hasBytes {
		rawBytes = params.Bytes
		blobEnt, chunkEntities, err = content.BuildCanonical(rawBytes)
		if err != nil {
			return handler.NewErrorResponse(500, "internal_error", "build blob: "+err.Error())
		}
		for _, c := range chunkEntities {
			if _, err := hctx.Store.Put(c); err != nil {
				return handler.NewErrorResponse(500, "internal_error", "store chunk: "+err.Error())
			}
		}
		blobHash, err = hctx.Store.Put(blobEnt)
		if err != nil {
			return handler.NewErrorResponse(500, "internal_error", "store blob: "+err.Error())
		}
	} else {
		blobHash = *params.Content
		var resp *handler.Response
		blobEnt, resp, err = admitContentBlob(hctx, blobHash)
		if resp != nil || err != nil {
			return resp, err
		}
	}

	if params.CreateDirs {
		if err := os.MkdirAll(filepath.Dir(fsPath), 0755); err != nil {
			return handler.NewErrorResponse(500, "io_error", "mkdir: "+err.Error())
		}
	}

	// Loop prevention (workbench-go row 2): the write/notify loop is closed by
	// CONTENT identity, not a recent-write clock. The watcher event this disk
	// write fires is suppressed downstream when the on-disk content already
	// hashes to the same blob (reverseWrite's currentDiskBlobHash check), and an
	// embedder's delivery handler (e.g. workbench blob-resolve) short-circuits
	// when the local tree already holds the same blob at the path. The old
	// reverseTracker clock is gone: it dropped genuine follow-up updates and
	// deletes within its window (silent tree/disk divergence).

	// Bytes mode keeps rawBytes (input already in hand); content mode
	// streams reassembly chunk-by-chunk to avoid double-buffering the
	// payload. Heap stays bounded under large content-mode writes.
	if hasBytes {
		if err := atomicWriteFile(fsPath, rawBytes); err != nil {
			return handler.NewErrorResponse(500, "io_error", "write: "+err.Error())
		}
	} else {
		if err := streamReassembleToFile(hctx.Store.Get, blobEnt, fsPath); err != nil {
			return handler.NewErrorResponse(500, "io_error", "write: "+err.Error())
		}
	}

	info, _ := os.Stat(fsPath)
	var modTime *uint64
	var size uint64
	if hasBytes {
		size = uint64(len(rawBytes))
	} else {
		var blob types.ContentBlobData
		_ = ecf.Decode(blobEnt.Data, &blob)
		size = blob.TotalSize
	}
	if info != nil {
		mt := uint64(info.ModTime().UnixMilli())
		modTime = &mt
		size = uint64(info.Size())
	}

	fileData := FileData{
		Path:       relativePath,
		Size:       size,
		ModifiedAt: modTime,
		Content:    blobHash,
		MediaType:  pickMediaType(params.MediaType, relativePath),
		Written:    true,
	}
	fileEntity, err := fileData.ToEntity()
	if err != nil {
		return handler.NewErrorResponse(500, "internal_error", "create file entity: "+err.Error())
	}

	// As at read: the path binds a file-bundle entry unless the entry bound
	// there is the one this write would bind (an app saving without a
	// change). Its content is the canonical blob (W6): a content-mode write
	// naming a blob chunked otherwise binds the bytes re-chunked, and its
	// result still names the caller's blob. The writer's declarations —
	// the caller's media type or nothing, and the time — sit beside the
	// entry (A14-2); the result's media type may be a guess, because the
	// result is not bound.
	if info != nil {
		h.statCache.Update(fsPath, info, blobHash, blobChunking(blobEnt), blobChunkSize(blobEnt))
	}
	src := fileSource{
		treePath:  treePath,
		fsPath:    fsPath,
		unchanged: unchangedOnDisk(h.statCache, store.DurableContent(hctx.Store), store.DurableIndex(hctx.LocationIndex), treePath, fsPath),
		blob: func() (hash.Hash, error) {
			if hasBytes {
				return blobHash, nil
			}
			raw, err := os.ReadFile(fsPath)
			if err != nil {
				return hash.Hash{}, err
			}
			return content.StoreCanonical(raw, hctx.Store)
		},
		declared: DeclarationData{MediaType: declaredMediaType(params.MediaType), ModifiedAt: modTime},
	}
	if _, err := bindFile(hctxBinder(hctx, "write"), h.modes, root, src); err != nil {
		return handler.NewErrorResponse(500, "storage_error", "bind file entry: "+err.Error())
	}

	// §4.3 inline-include: blob always, chunks when small. Bytes-mode
	// has chunkEntities in hand; content-mode reuses the chunks already
	// in the store (decode the blob to enumerate, skip re-fetch if absent).
	included := map[hash.Hash]entity.Entity{blobHash: blobEnt}
	if size <= types.InlineThreshold {
		if hasBytes {
			for _, c := range chunkEntities {
				included[c.ContentHash] = c
			}
		} else {
			var blob types.ContentBlobData
			if ecf.Decode(blobEnt.Data, &blob) == nil {
				for _, ch := range blob.Chunks {
					if ent, ok := hctx.Store.Get(ch); ok {
						included[ch] = ent
					}
				}
			}
		}
	}

	return &handler.Response{Status: 200, Result: fileEntity, Included: included}, nil
}

// LIST_DEFAULT_LIMIT and LIST_MAX_LIMIT (§4.2).
const (
	listDefaultLimit = 256
	listMaxLimit     = 1000
)

// handleList lists directory contents from the filesystem, one page at a
// time (§4.2): the admitted entries ascending by the bytes of their names,
// the page after params.cursor (compared, never resolved as a path), at most
// limit entries, total the count admitted, and a cursor iff entries remain.
func (h *Handler) handleList(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	treePath, err := extractResourcePath(hctx)
	if err != nil {
		return handler.NewErrorResponse(400, "invalid_resource", err.Error())
	}

	h.mu.Lock()
	root := h.findRootMapping(treePath, string(hctx.LocalPeerID))
	h.mu.Unlock()
	if root == nil {
		return handler.NewErrorResponse(404, "root_mapping_not_found", "no root mapping for path: "+treePath)
	}

	fsPath, relativePath, err := resolveFSPath(root, string(hctx.LocalPeerID), treePath)
	if err != nil {
		return resolveRefusal(err)
	}

	entries, err := os.ReadDir(fsPath)
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
		// §4.0: ENOENT and ENOTDIR only.
		return handler.NewErrorResponse(404, "directory_not_found", "directory not found: "+relativePath)
	case errors.Is(err, fs.ErrPermission):
		return handler.NewErrorResponse(403, "filesystem_refused", "readdir: "+err.Error())
	case err != nil:
		return handler.NewErrorResponse(500, "io_error", "readdir: "+err.Error())
	}
	// The params are read where §4.2's handle_list reads them: after the
	// root and the directory, so a path under no root is 404 whatever it asks.
	var params ListRequestData
	if req.Params.Type != "" {
		if params, err = ListRequestDataFromEntity(req.Params); err != nil {
			return handler.NewErrorResponse(400, "invalid_params", "decode list request: "+err.Error())
		}
	}
	limit := uint64(listDefaultLimit)
	if params.Limit != nil {
		if *params.Limit == 0 {
			return handler.NewErrorResponse(400, "invalid_params", "limit must be at least 1")
		}
		limit = min(*params.Limit, listMaxLimit)
	}

	var children []DirectoryEntryData
	listed := make(map[string]bool, len(entries))
	for _, entry := range entries {
		// §8.4: a listed path or name is not listed, and not counted.
		if root.excludedEntry(fsPath, entry.Name()) {
			continue
		}
		if matchesExclude(entry.Name(), root.Exclude) {
			continue
		}
		// Include filter applies to files only — dirs are always shown
		// so the user can navigate down to included files in subtrees.
		if !entry.IsDir() && !matchesInclude(entry.Name(), root.Include) {
			continue
		}

		// §8.5a: an entry is listed under its bound name; one whose name is
		// not UTF-8 is bound under none, and a collision's name is listed
		// once, for the entry it is bound for.
		name, ok := root.listedName(relativePath, fsPath, entry.Name())
		if !ok || listed[name] {
			continue
		}
		listed[name] = true

		if reservedInFolder(treePath + name) {
			continue
		}

		childEntry := DirectoryEntryData{
			Name:       name,
			EntityPath: treePath + name,
			EntryType:  "file",
		}
		if entry.IsDir() {
			childEntry.EntryType = "directory"
		}

		info, err := entry.Info()
		if err == nil {
			mt := uint64(info.ModTime().UnixMilli())
			childEntry.ModifiedAt = &mt
			if !entry.IsDir() {
				sz := uint64(info.Size())
				childEntry.Size = &sz
			}
		}

		children = append(children, childEntry)
	}

	// Go compares strings by their bytes, which is the normative order.
	sort.Slice(children, func(i, j int) bool { return children[i].Name < children[j].Name })
	total := uint64(len(children))
	after := children
	if params.Cursor != nil {
		i := sort.Search(len(children), func(i int) bool { return children[i].Name > *params.Cursor })
		after = children[i:]
	}
	page := after
	if uint64(len(page)) > limit {
		page = page[:limit]
	}
	dirData := DirectoryData{
		Path:     relativePath,
		Children: page,
		Total:    &total,
	}
	if len(after) > len(page) {
		last := page[len(page)-1].Name
		dirData.Cursor = &last
	}
	dirEntity, err := dirData.ToEntity()
	if err != nil {
		return handler.NewErrorResponse(500, "internal_error", "create directory entity: "+err.Error())
	}

	return &handler.Response{Status: 200, Result: dirEntity}, nil
}

// handleDelete removes a file from the filesystem and the tree (§4.4).
func (h *Handler) handleDelete(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	treePath, err := extractResourcePath(hctx)
	if err != nil {
		return handler.NewErrorResponse(400, "invalid_resource", err.Error())
	}

	h.mu.Lock()
	root := h.findRootMapping(treePath, string(hctx.LocalPeerID))
	h.mu.Unlock()
	if root == nil {
		return handler.NewErrorResponse(404, "root_mapping_not_found", "no root mapping for path: "+treePath)
	}
	if root.ReadOnly {
		return handler.NewErrorResponse(403, "read_only_root", "root mapping is read-only")
	}

	fsPath, relativePath, err := resolveFSPath(root, string(hctx.LocalPeerID), treePath)
	if err != nil {
		return resolveRefusal(err)
	}
	if reservedInFolder(treePath) {
		return handler.NewErrorResponse(400, "invalid_params", "a folder's .folder and .merge-rule are not files (APP-CONVENTION-FILES F-1, A14-2)")
	}

	existed := true
	if err := os.Remove(fsPath); err != nil {
		if os.IsNotExist(err) {
			existed = false
		} else {
			return handler.NewErrorResponse(500, "io_error", "delete: "+err.Error())
		}
	}

	// Remove from tree.
	if _, _, _, err := hctx.TreeRemove(treePath, "delete"); err != nil {
		return nil, err
	}

	deletedData := DeletedData{Path: relativePath, Existed: existed}
	deletedEntity, err := deletedData.ToEntity()
	if err != nil {
		return handler.NewErrorResponse(500, "internal_error", "create deleted entity: "+err.Error())
	}

	return &handler.Response{Status: 200, Result: deletedEntity}, nil
}

// handleWatch starts or stops filesystem monitoring for a root mapping (§4.5).
func (h *Handler) handleWatch(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context

	// §4.5 as Am. 3 14.4 has it: the resource names the root, so the core
	// judges watch at the root like every other operation.
	target, err := extractResourcePath(hctx)
	if err != nil {
		return handler.NewErrorResponse(400, "invalid_request", err.Error())
	}
	rootName, ok := watchedRoot(target, string(hctx.LocalPeerID))
	if !ok {
		return handler.NewErrorResponse(400, "invalid_request", "watch names exactly one root, host/filesystem/{root}: "+target)
	}
	var params WatchRequestData
	if req.Params.Type != "" {
		if params, err = WatchRequestDataFromEntity(req.Params); err != nil {
			return handler.NewErrorResponse(400, "invalid_params", "decode watch request: "+err.Error())
		}
	}

	action := params.Action
	if action == "" {
		action = "start"
	}

	h.mu.Lock()
	root, exists := h.roots[rootName]
	h.mu.Unlock()
	if !exists {
		return handler.NewErrorResponse(404, "root_mapping_not_found", "no root mapping named: "+rootName)
	}

	watcherPath := watchPathPrefix + rootName

	if action == "stop" {
		h.mu.Lock()
		w, ok := h.watchers[rootName]
		if ok {
			delete(h.watchers, rootName)
		}
		h.mu.Unlock()
		if ok {
			w.Stop() // waits for its final flush; never under h.mu
		}

		if !ok {
			return handler.NewErrorResponse(404, "watcher_not_found", "no active watcher for: "+rootName)
		}

		wcData := WatcherConfigData{RootName: rootName, Status: "stopped"}
		wcEntity, err := wcData.ToEntity()
		if err != nil {
			return handler.NewErrorResponse(500, "internal_error", "create watcher config: "+err.Error())
		}
		wh, _ := hctx.Store.Put(wcEntity)
		if _, err := hctx.TreeSet(watcherPath, wh, "watch"); err != nil {
			return handler.NewErrorResponse(500, "storage_error", "bind watcher config: "+err.Error())
		}

		return &handler.Response{Status: 200, Result: wcEntity}, nil
	}

	// action == "start"
	var debounceMs uint64 = 2000
	if params.DebounceMs != nil {
		debounceMs = *params.DebounceMs
	}

	// The watcher outlives this request, and what it writes is LOCAL-FILES'
	// own code: it writes through the durable index, judged against
	// LOCAL-FILES' grant (DOMAIN-LOCAL-FILES §9; core -C Am. 8 §14).
	own := handler.NewOwnCode(store.DurableContent(hctx.Store), store.DurableIndex(hctx.LocationIndex), hctx.LocalPeerID, hctx.LocalIdentityHash, handlerPattern).Index()
	// Am. 7 18.1: the directory at the root's path is the one configured.
	if err := checkRootIdentity(store.DurableContent(hctx.Store), own, rootName, root.FSRoot); errors.Is(err, ErrRootIdentityChanged) {
		h.persistWatcherState(store.DurableContent(hctx.Store), own, rootName, "error", 0, ErrRootIdentityChanged.Error())
		// The watcher state carries root_identity_changed (18.1); the
		// answer is 409 conflict, the default code there (§3.3).
		return handler.NewErrorResponse(409, "conflict", "root_identity_changed: the directory at root "+rootName+"'s path is not the one configured (Am. 7 18.1): write its configuration again to accept it")
	}
	w, err := newWatcher(root, debounceMs, store.DurableContent(hctx.Store), own, h.logger, h.statCache)
	if err != nil {
		errMsg := err.Error()
		wcData := WatcherConfigData{RootName: rootName, Status: "error", ErrorMessage: errMsg}
		wcEntity, _ := wcData.ToEntity()
		if wcEntity.Type != "" {
			wh, _ := hctx.Store.Put(wcEntity)
			// Best-effort: we're already returning an error, so we don't
			// fail harder if the error-status bind itself fails — but log it.
			if _, err := hctx.TreeSet(watcherPath, wh, "watch"); err != nil && h.logger != nil {
				h.logger.Printf("host-filesystem: bind watcher error status failed: %v", err)
			}
		}
		return handler.NewErrorResponse(500, "watcher_error", "start watcher: "+errMsg)
	}

	w.owner = h
	h.mu.Lock()
	old, hadOld := h.watchers[rootName]
	h.watchers[rootName] = w
	h.mu.Unlock()
	// Stop the one it replaces, outside h.mu: Stop waits for its final flush.
	if hadOld {
		old.Stop()
	}

	h.beginRoot(root) // A14-2 (seen_file.go)
	w.Start(ctx)
	h.startReconciled(root)

	dms := debounceMs
	wcData := WatcherConfigData{RootName: rootName, Status: "active", DebounceMs: &dms}
	wcEntity, err := wcData.ToEntity()
	if err != nil {
		return handler.NewErrorResponse(500, "internal_error", "create watcher config: "+err.Error())
	}
	wh, _ := hctx.Store.Put(wcEntity)
	if _, err := hctx.TreeSet(watcherPath, wh, "watch"); err != nil {
		return handler.NewErrorResponse(500, "storage_error", "bind watcher config: "+err.Error())
	}

	return &handler.Response{Status: 200, Result: wcEntity}, nil
}

// extractResourcePath gets the first EFFECTIVE target path (§5.2, 0.8.2.20) from
// the handler context resource, never resource.Targets[0] — the F68 subject
// rule. An empty effective set (absent, or a lone caller-excluded target) is the
// missing-resource case.
// watchedRoot is the root a watch target names: exactly host/filesystem/{root}
// in this peer's frame, nothing above it and nothing beneath it.
func watchedRoot(target, local string) (string, bool) {
	p := absoluteUnder(local, target)
	if local != "" {
		rest, ok := strings.CutPrefix(p, "/"+local+"/")
		if !ok {
			return "", false
		}
		p = rest
	}
	name, ok := strings.CutPrefix(p, handlerPattern+"/")
	if !ok || name == "" || strings.Contains(name, "/") {
		return "", false
	}
	return name, true
}

func extractResourcePath(hctx *handler.HandlerContext) (string, error) {
	if hctx == nil {
		return "", errorf("missing resource target")
	}
	eff := hctx.EffectiveTargets()
	if len(eff) == 0 {
		return "", errorf("missing resource target")
	}
	return eff[0], nil
}

func errorf(msg string) error {
	return &simpleError{msg: msg}
}

type simpleError struct{ msg string }

func (e *simpleError) Error() string { return e.msg }

// guessMediaType derives an IANA media type from the path extension via
// Go's mime registry. Returns nil when the extension is unknown — the
// FileData.MediaType field is optional per v1.2 §5.1 and absence is
// preferred over a guessed-wrong value.
func guessMediaType(path string) *string {
	mt := mime.TypeByExtension(filepath.Ext(path))
	if mt == "" {
		return nil
	}
	return &mt
}

// declaredMediaType is a caller's media type, or nothing.
func declaredMediaType(supplied *string) *string {
	if supplied != nil && *supplied != "" {
		return supplied
	}
	return nil
}

// blobChunking and blobChunkSize read a blob entity's declared chunking,
// falling back to the local default for an entity that does not decode.
func blobChunking(e entity.Entity) uint64 {
	var bd types.ContentBlobData
	if ecf.Decode(e.Data, &bd) != nil {
		return types.ChunkingFastCDC
	}
	return bd.Chunking
}

func blobChunkSize(e entity.Entity) uint64 {
	var bd types.ContentBlobData
	if ecf.Decode(e.Data, &bd) != nil || bd.ChunkSize == 0 {
		return types.DefaultChunkSize
	}
	return bd.ChunkSize
}

// pickMediaType prefers the caller-supplied media type, falling back to
// the path-extension guess.
func pickMediaType(supplied *string, path string) *string {
	if supplied != nil && *supplied != "" {
		return supplied
	}
	return guessMediaType(path)
}

// admitContentBlob is A-67 §15.5 at DOMAIN-LOCAL-FILES §4.3 content mode: the
// blob hash the caller names, and every chunk hash the blob lists, is admitted
// only as core -L Amendment 5 item 3 says —
//
//	(a) bound at {system/content}/{hex(H)} with the principal's `get` of that
//	    leaf passing in system/content's frame (content.Readable), or
//	(b) supplied in this request's `included`, keyed by the hash the peer
//	    recomputes, never by the map key the request chose.
//
// That this peer HOLDS a hash admits it for no one. Anything not admitted is
// answered 404 content_not_found, the answer for a blob not held, and nothing
// is persisted or written. A chunk is a hash the blob's author wrote, so it
// admits nothing by riding inside an admitted blob (Amendment 5 item 4).
//
// A supplied entity that is not a blob is 400 invalid_params: the caller sent
// its bytes, so naming its type discloses nothing (A-67 §15.6, wrong-type
// row), and so is a supplied listed chunk that is not a chunk. A named,
// unsupplied entity of the wrong type is the not-held answer.
//
// Only once every hash is admitted is each supplied entity persisted, so the
// file entity the write binds references a blob this peer holds, and
// reassembly reads exactly the admitted hashes from the store.
func admitContentBlob(hctx *handler.HandlerContext, blobHash hash.Hash) (entity.Entity, *handler.Response, error) {
	notHeld := func() (entity.Entity, *handler.Response, error) {
		resp, err := handler.NewErrorResponse(404, "content_not_found", "blob not found in content store")
		return entity.Entity{}, resp, err
	}
	carried := make(map[hash.Hash]entity.Entity, len(hctx.Included))
	for _, e := range hctx.Included {
		if e.Validate() == nil {
			carried[e.ContentHash] = e
		}
	}
	admit := func(h hash.Hash) (ent entity.Entity, ok, supplied bool) {
		if e, ok := carried[h]; ok {
			return e, true, true
		}
		e, ok := content.Readable(hctx, contentNamespace, h)
		return e, ok, false
	}

	blobEnt, ok, supplied := admit(blobHash)
	if !ok {
		return notHeld()
	}
	var blob types.ContentBlobData
	if blobEnt.Type != types.TypeContentBlob || ecf.Decode(blobEnt.Data, &blob) != nil {
		if supplied {
			resp, err := handler.NewErrorResponse(400, "invalid_params", "content does not name a system/content/blob")
			return entity.Entity{}, resp, err
		}
		return notHeld()
	}
	// CONTENT 3.9 §2.1 (*Well-formed*): a malformed blob (sizes absent, one
	// per chunk not, a zero size, a wrong sum) is not used for reassembly.
	// 400 invalid_params, refused before anything is persisted (§2.1, the
	// code ruled at the fold), as a blob that is not a blob is: the
	// caller named content that cannot be written as named. A held blob in
	// that shape is refused the same way, since naming it discloses nothing
	// the caller's own bytes did not.
	if err := content.CheckWellFormed(blob); err != nil {
		resp, rerr := handler.NewErrorResponse(400, "invalid_params", "content names a malformed blob: "+err.Error())
		return entity.Entity{}, resp, rerr
	}
	var toPersist []entity.Entity
	if supplied {
		toPersist = append(toPersist, blobEnt)
	}
	admitted := make([]entity.Entity, 0, len(blob.Chunks))
	for _, c := range blob.Chunks {
		ce, ok, sup := admit(c)
		if !ok {
			return notHeld()
		}
		// The wrong-type row holds for a chunk as for the blob, and is
		// decided here, before anything is persisted: a refused write
		// persists none of what it was supplied (A-67 §14.1).
		if ce.Type != types.TypeContentChunk {
			if sup {
				resp, err := handler.NewErrorResponse(400, "invalid_params", "a listed chunk is not a system/content/chunk")
				return entity.Entity{}, resp, err
			}
			return notHeld()
		}
		admitted = append(admitted, ce)
		if sup {
			toPersist = append(toPersist, ce)
		}
	}
	// CONTENT 3.9 §2.1: each chunk is the length the blob's sizes name (400
	// invalid_params otherwise). Judged once every
	// chunk is admitted, so the answer is never about a chunk the caller
	// cannot read; a blob that places a byte wrongly is not reassembled.
	for i, ce := range admitted {
		var cd types.ContentChunkData
		if err := ecf.Decode(ce.Data, &cd); err != nil || content.CheckChunk(blob, i, cd.Payload) != nil {
			resp, rerr := handler.NewErrorResponse(400, "invalid_params", fmt.Sprintf("listed chunk %d is not the length the blob's sizes name", i))
			return entity.Entity{}, resp, rerr
		}
	}
	for _, e := range toPersist {
		if _, err := hctx.Store.Put(e); err != nil {
			resp, rerr := handler.NewErrorResponse(500, "internal_error", "store supplied content: "+err.Error())
			return entity.Entity{}, resp, rerr
		}
	}
	return blobEnt, nil, nil
}

// reassembleBlob loads a blob entity's chunks from the content store and
// returns the concatenated payload bytes. Per CONTENT v3.6 §3.4,
// reassembly is byte-concatenation in chunks-list order; FastCDC is
// symmetric and produces no boundary metadata to interpret.
func reassembleBlob(cs store.ContentStore, blobEnt entity.Entity) ([]byte, error) {
	blob, err := content.DecodeWellFormed(blobEnt)
	if err != nil {
		return nil, fmt.Errorf("decode blob: %w", err)
	}
	buf := make([]byte, 0, blob.TotalSize)
	for i, chunkHash := range blob.Chunks {
		ent, ok := cs.Get(chunkHash)
		if !ok {
			return nil, fmt.Errorf("chunk %d (%x) missing from content store", i, chunkHash.Digest[:8])
		}
		var chunk types.ContentChunkData
		if err := ecf.Decode(ent.Data, &chunk); err != nil {
			return nil, fmt.Errorf("decode chunk %d: %w", i, err)
		}
		if err := content.CheckChunk(blob, i, chunk.Payload); err != nil {
			return nil, err
		}
		buf = append(buf, chunk.Payload...)
	}
	if uint64(len(buf)) != blob.TotalSize {
		return nil, fmt.Errorf("reassembled size %d does not match blob total_size %d", len(buf), blob.TotalSize)
	}
	return buf, nil
}

// atomicWriteFile writes data to fsPath via a sibling temp file +
// fsync + rename + parent-dir fsync (POSIX). On POSIX, the rename is
// atomic within the same directory; the parent-dir fsync after rename
// closes a crash-consistency hole — per POSIX fsync(2) and ext4/xfs/btrfs
// semantics, rename() returning success means the kernel has *queued*
// the directory-entry update, not that it is on stable storage. Without
// the parent-dir fsync, a power loss within the writeback window can
// silently drop the rename even though the temp file was fsync'd.
// Per DOMAIN-LOCAL-FILES v1.3 §4.3. Windows MoveFileEx with
// MOVEFILE_REPLACE_EXISTING provides equivalent semantics without the
// parent-dir step; os.Rename uses MoveFileEx on Windows.
func atomicWriteFile(fsPath string, data []byte) error {
	return atomicWriteFileFrom(fsPath, bytes.NewReader(data))
}

// atomicWriteFileFrom is the streaming variant of atomicWriteFile. It
// copies bytes from r into the temp file via io.Copy (default 32 KiB
// staging buffer) instead of materializing the full payload in memory.
// Used by reverse-write paths for content >INLINE_THRESHOLD so reassembly
// streams chunk-by-chunk to disk — heap stays at one chunk in flight
// rather than the full file size (workbench's Case 5 64 MiB heap delta
// observation: full-buffer reassembly cost ~2× file size on the receiver).
//
// Durability semantics are identical to atomicWriteFile: sibling temp
// file + fsync + rename + parent-dir fsync.
func atomicWriteFileFrom(fsPath string, r io.Reader) error {
	dir := filepath.Dir(fsPath)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(fsPath)+".*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }

	if _, err := io.Copy(tmp, r); err != nil {
		tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	// The replaced file's mode carries across the rename (workbench -08-e
	// CG-08e-1): a temp file is created 0600, and a replacing write that
	// set a literal 0644 cleared an executable bit on every sync. Set on
	// the temp before the rename, so the path never shows another mode.
	_ = os.Chmod(tmpPath, modeToKeep(fsPath))
	if err := os.Rename(tmpPath, fsPath); err != nil {
		cleanup()
		return err
	}
	if runtime.GOOS != "windows" {
		if d, derr := os.Open(dir); derr == nil {
			_ = d.Sync()
			_ = d.Close()
		}
	}
	return nil
}

// modeToKeep is the permission a write into fsPath leaves it with: the mode
// of the regular file it replaces, or 0644 for a new file. Only the
// permission bits carry; a path that is not a regular file (absent, or
// anything else) takes the default.
func modeToKeep(fsPath string) os.FileMode {
	if info, err := os.Lstat(fsPath); err == nil && info.Mode().IsRegular() {
		return info.Mode().Perm()
	}
	return 0644
}

// streamReassembleToFile writes a blob's reassembled payload to fsPath
// chunk-by-chunk, holding at most one chunk in memory at a time. The
// existing reassembleBlob helper materializes the whole []byte and is
// kept for the small-content paths (<= INLINE_THRESHOLD) where the full
// buffer is cheap. For larger content, this streaming variant pairs
// with atomicWriteFileFrom to keep receiver-side heap bounded.
//
// Per CONTENT v3.6 §7.2 streaming-reassembly SHOULD ≥ 64 MiB; this
// closes the "10 GB OOMs the receiver" cliff DOMAIN-LOCAL-FILES v1.3
// Amendment 1 L4 named.
func streamReassembleToFile(get func(hash.Hash) (entity.Entity, bool), blobEnt entity.Entity, fsPath string) error {
	return streamReassembleToFileMode(get, blobEnt, fsPath, modeToKeep(fsPath))
}

// streamReassembleToFileMode is streamReassembleToFile leaving the file with
// mode, set on the temp before the rename: the reverse write of a file entry
// applies its executable flag that way (FILES A14-6).
func streamReassembleToFileMode(get func(hash.Hash) (entity.Entity, bool), blobEnt entity.Entity, fsPath string, mode os.FileMode) error {
	// CONTENT 3.9 §2.1, §3.3: a malformed blob is never reassembled, and every
	// chunk's length is checked against the blob's sizes as it streams.
	blob, err := content.DecodeWellFormed(blobEnt)
	if err != nil {
		return fmt.Errorf("decode blob: %w", err)
	}
	dir := filepath.Dir(fsPath)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(fsPath)+".*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }

	var written uint64
	for i, chunkHash := range blob.Chunks {
		ent, ok := get(chunkHash)
		if !ok {
			tmp.Close()
			cleanup()
			return fmt.Errorf("chunk %d (%s) missing from content store", i, chunkHash)
		}
		var chunk types.ContentChunkData
		if err := ecf.Decode(ent.Data, &chunk); err != nil {
			tmp.Close()
			cleanup()
			return fmt.Errorf("decode chunk %d: %w", i, err)
		}
		if err := content.CheckChunk(blob, i, chunk.Payload); err != nil {
			tmp.Close()
			cleanup()
			return err
		}
		n, werr := tmp.Write(chunk.Payload)
		if werr != nil {
			tmp.Close()
			cleanup()
			return werr
		}
		written += uint64(n)
	}
	if written != blob.TotalSize {
		tmp.Close()
		cleanup()
		return fmt.Errorf("streamed size %d does not match blob total_size %d", written, blob.TotalSize)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	// The replaced file's mode carries across the rename (workbench -08-e
	// CG-08e-1): a temp file is created 0600, and a replacing write that
	// set a literal 0644 cleared an executable bit on every sync. Set on
	// the temp before the rename, so the path never shows another mode.
	_ = os.Chmod(tmpPath, mode)
	if err := os.Rename(tmpPath, fsPath); err != nil {
		cleanup()
		return err
	}
	if runtime.GOOS != "windows" {
		if d, derr := os.Open(dir); derr == nil {
			_ = d.Sync()
			_ = d.Close()
		}
	}
	return nil
}
