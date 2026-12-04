package localfiles

import (
	"context"
	"errors"
	"io/fs"
	"os"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/content"
)

// handleGetRequest is DOMAIN-LOCAL-FILES v1.6 DRAFT 4 §3.2 / §3.5 (cut B B-2,
// workbench-go ROUTING-2026-11-06-c): a mounted file's bytes are read through
// the folder, and only through it. The resource is the file's tree path, so
// the caller's grant is checked on that path by dispatch with operation
// get-request. The membership check is against THIS HANDLER's record of the
// path — the blob it computes from the disk, through the stat cache — never
// the content of whatever entity is bound there: a sync peer holding
// system/tree:put on the prefix can bind a file entity naming another
// folder's blob (§3.2 item 3).
//
// Not built here: §3.5's 503 blob_pending_sync arm for a pending reverse
// write — go tracks no pending set, so a pending new file answers 404. And
// go persists every chunk on read (v1.5), so a chunk is cut from the disk
// only by re-indexing the file, never by a ranged read (§4.6 is cut C).
func (h *Handler) handleGetRequest(_ context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if hctx == nil || hctx.Store == nil {
		return handler.NewErrorResponse(500, "internal_error", "missing store")
	}
	treePath, err := extractResourcePath(hctx)
	if err != nil {
		return handler.NewErrorResponse(400, "path_required", err.Error())
	}
	params, err := GetRequestDataFromEntity(req.Params)
	if err != nil {
		return handler.NewErrorResponse(400, "invalid_params", "decode get-request: "+err.Error())
	}
	if params.BlobHash.IsZero() || len(params.Hashes) == 0 {
		return handler.NewErrorResponse(400, "invalid_params", "get-request names a blob_hash and at least one hash")
	}

	h.mu.Lock()
	root := h.findRootMapping(treePath)
	h.mu.Unlock()
	if root == nil {
		return handler.NewErrorResponse(404, "no_root_mapping", "no root mapping for path: "+treePath)
	}
	fsPath, relativePath, err := resolveFSPath(root, treePath)
	if err != nil {
		return handler.NewErrorResponse(403, "path_traversal_rejected", err.Error())
	}
	info, err := os.Stat(fsPath)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return handler.NewErrorResponse(404, "file_not_found", "file not found: "+relativePath)
	case errors.Is(err, fs.ErrPermission):
		return handler.NewErrorResponse(403, "filesystem_refused", "stat: "+err.Error())
	case err != nil:
		return handler.NewErrorResponse(500, "io_error", "stat: "+err.Error())
	case info.IsDir():
		return handler.NewErrorResponse(400, "use_list_for_directories", "use list operation for directories")
	}

	// §3.2 item 3: the handler's record for the path, never the tree binding.
	// The disk is chunked the way the named blob says it was, when this peer
	// holds that blob (F-3): a path whose bound record came from a peer with
	// another chunk size keeps that record under L-2, and the disk holds the
	// same bytes. The comparison is still against the disk, never the binding.
	chunking, chunkSize := namedChunking(hctx.Store, params.BlobHash)
	record, err := h.currentDiskBlobHash(fsPath, chunking, chunkSize)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return handler.NewErrorResponse(403, "filesystem_refused", err.Error())
		}
		return handler.NewErrorResponse(500, "io_error", err.Error())
	}
	if record != params.BlobHash {
		return handler.NewErrorResponse(409, "hash_mismatch", "this path's content is not that blob")
	}
	blob, gerr := h.indexedBlob(hctx.Store, fsPath, record, chunking, chunkSize)
	if gerr != nil {
		return gerr.resp()
	}
	inBlob := make(map[hash.Hash]bool, len(blob.Chunks))
	for _, c := range blob.Chunks {
		inBlob[c] = true
	}
	for _, c := range params.Hashes {
		if !inBlob[c] {
			return handler.NewErrorResponse(400, "invalid_params", "a requested chunk is not in the blob: "+c.String())
		}
	}

	limit := getRequestFrameLimit(hctx)
	found := make([]hash.Hash, 0, len(params.Hashes))
	missing := make([]hash.Hash, 0)
	included := make(map[hash.Hash]entity.Entity, len(params.Hashes))
	var running uint64
	for i, c := range params.Hashes {
		chunk, ok := hctx.Store.Get(c)
		if !ok {
			// The record says the disk holds this blob, and go persists every
			// chunk it indexes; a chunk gone from the store is re-cut by
			// re-indexing. If the disk moved under the record, the re-index
			// yields another blob and nothing is served.
			if _, rerr := h.reindex(hctx.Store, fsPath, record, chunking, chunkSize); rerr != nil {
				return rerr.resp()
			}
			if chunk, ok = hctx.Store.Get(c); !ok {
				return handler.NewErrorResponse(500, "storage_error", "an indexed chunk is not in the store: "+c.String())
			}
		}
		raw, err := ecf.Encode(chunk)
		if err != nil {
			return nil, err
		}
		if running+uint64(len(raw)) > limit {
			missing = append(missing, params.Hashes[i:]...)
			break
		}
		running += uint64(len(raw))
		included[c] = chunk
		found = append(found, c)
	}
	result, err := types.ContentGetResponseData{Found: found, Missing: missing}.ToEntity()
	if err != nil {
		return nil, err
	}
	return &handler.Response{Status: 200, Result: result, Included: included}, nil
}

type getRequestErr struct {
	status uint
	code   string
	msg    string
}

func (e *getRequestErr) resp() (*handler.Response, error) {
	return handler.NewErrorResponse(e.status, e.code, e.msg)
}

// indexedBlob returns the blob entity the record names, indexing the file
// (persisting the blob and its chunks, binding nothing) when it is not yet
// in the store.
func (h *Handler) indexedBlob(cs store.ContentStore, fsPath string, record hash.Hash, chunking, chunkSize uint64) (types.ContentBlobData, *getRequestErr) {
	ent, ok := cs.Get(record)
	if !ok {
		var gerr *getRequestErr
		if ent, gerr = h.reindex(cs, fsPath, record, chunking, chunkSize); gerr != nil {
			return types.ContentBlobData{}, gerr
		}
	}
	var blob types.ContentBlobData
	if ent.Type != types.TypeContentBlob || ecf.Decode(ent.Data, &blob) != nil {
		return types.ContentBlobData{}, &getRequestErr{500, "storage_error", "the record names an entity that is not a blob"}
	}
	return blob, nil
}

// reindex re-reads and re-chunks the file, persisting the blob and its
// chunks. It serves nothing unless the disk still holds the recorded blob:
// a moved file invalidates the stat-cache entry and answers 409, the remedy
// being the caller's re-read (§3.5).
func (h *Handler) reindex(cs store.ContentStore, fsPath string, record hash.Hash, chunking, chunkSize uint64) (entity.Entity, *getRequestErr) {
	raw, err := os.ReadFile(fsPath)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return entity.Entity{}, &getRequestErr{403, "filesystem_refused", err.Error()}
		}
		return entity.Entity{}, &getRequestErr{500, "io_error", err.Error()}
	}
	blobEnt, chunks, err := content.BuildBlob(raw, chunkRanges(raw, chunking, chunkSize), chunking, chunkSize)
	if err != nil {
		return entity.Entity{}, &getRequestErr{500, "internal_error", "build blob: " + err.Error()}
	}
	if blobEnt.ContentHash != record {
		h.statCache.Invalidate(fsPath)
		return entity.Entity{}, &getRequestErr{409, "hash_mismatch", "the file changed on disk"}
	}
	for _, c := range chunks {
		if _, err := cs.Put(c); err != nil {
			return entity.Entity{}, &getRequestErr{500, "storage_error", "store chunk: " + err.Error()}
		}
	}
	if _, err := cs.Put(blobEnt); err != nil {
		return entity.Entity{}, &getRequestErr{500, "storage_error", "store blob: " + err.Error()}
	}
	return blobEnt, nil
}

// namedChunking is the chunking a held blob declares, and the local default
// when the blob is not held or is not a blob.
func namedChunking(cs store.ContentStore, bh hash.Hash) (uint64, uint64) {
	if e, ok := cs.Get(bh); ok && e.Type == types.TypeContentBlob {
		var bd types.ContentBlobData
		if ecf.Decode(e.Data, &bd) == nil && bd.ChunkSize != 0 {
			return bd.Chunking, bd.ChunkSize
		}
	}
	return types.ChunkingFastCDC, types.DefaultChunkSize
}

// getRequestFrameLimit is the response budget for included chunks, in the
// shape of ext/content's get: the connection's frame budget less a margin for
// the envelope (CONTENT §4.2: include what fits in request order, the rest is
// missing).
func getRequestFrameLimit(hctx *handler.HandlerContext) uint64 {
	const defaultBudget, margin uint64 = 16 * 1024 * 1024, 64 * 1024
	budget := defaultBudget
	if hctx.ConnectionState != nil {
		if c, ok := hctx.ConnectionState.(interface{ EffectiveFrameBudget() uint64 }); ok {
			budget = c.EffectiveFrameBudget()
		}
	}
	if budget <= margin {
		return 1
	}
	return budget - margin
}
