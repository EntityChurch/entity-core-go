package repos

import (
	"context"
	"strings"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/content"
	"go.entitychurch.org/entity-core-go/ext/filebundle"
	"go.entitychurch.org/entity-core-go/ext/revision"
)

// HandlerPattern is where the serve handler is bound: /{owner}/app/repos
// (REPOS Am. 9 §13f.1).
const HandlerPattern = "app/repos"

// The two operations, CONTENT §4.2's convention, and their inputs,
// `{pattern}/{operation}`.
const (
	GetRequest            = "get-request"
	TypeGetRequest        = HandlerPattern + "/" + GetRequest
	GetVersionRequest     = "get-version-request"
	TypeGetVersionRequest = HandlerPattern + "/" + GetVersionRequest
)

// GetRequestData is get-request: the blob the caller believes the path
// holds now, and the hashes of it wanted (the blob, its chunks, or both).
type GetRequestData struct {
	BlobHash hash.Hash   `cbor:"blob_hash"`
	Hashes   []hash.Hash `cbor:"hashes"`
}

// ToEntity encodes the request.
func (d GetRequestData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeGetRequest, cbor.RawMessage(raw))
}

// GetVersionRequestData is get-version-request (§13f.1; FILES A18-1's shape,
// field for field): the same, at the path in version.
type GetVersionRequestData struct {
	Version  hash.Hash   `cbor:"version"`
	BlobHash hash.Hash   `cbor:"blob_hash"`
	Hashes   []hash.Hash `cbor:"hashes"`
}

// ToEntity encodes the request.
func (d GetVersionRequestData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeGetVersionRequest, cbor.RawMessage(raw))
}

// Handler serves a repository file's bytes through the file (REPOS Am. 9
// §13f): `get-request` at a file entry's tree path for what is bound there
// now, `get-version-request` for what the path holds in a version of the
// repository's history. Whoever may read a repository's files may read their
// bytes, and nothing in system/content is granted. The dispatcher checked
// the caller's grant on the path before the body runs.
//
// What the body checks (CONTENT §4.4 step 1, then step 2):
//
//  1. The resource lies under the versioned prefix of a repository this
//     peer's catalog lists, else 404 not_found.
//  2. get-request: an app/file-bundle/file is bound at the path, else 404
//     not_found. get-version-request: version is in the prefix's history
//     and a file entry is at the path in its tree, else every hash is
//     `missing`.
//  3. Its content is the blob_hash asked, else every hash is `missing`.
//  4. ⛔ §13f.2: the bytes were admitted for THAT entry in this repository
//     (Admitted), else every hash is `missing`. The record at the path is
//     not proof: a merged version's entries were written by another party,
//     who chose every hash in them.
//  5. Each hash asked is the blob or one of its chunks, else that hash is
//     `missing`.
//
// A hash not admitted is answered exactly as a hash not held, so the answer
// is no oracle for what this peer holds elsewhere.
type Handler struct {
	admitted Admitted
}

// NewHandler is the serve handler, with its own in-memory proof. A Host on
// the same peer writes to it (Host.admitted).
func NewHandler() *Handler { return &Handler{admitted: NewMemoryAdmitted()} }

// NewHandlerWith is the serve handler over a proof a host keeps elsewhere
// (one that survives a restart).
func NewHandlerWith(a Admitted) *Handler { return &Handler{admitted: a} }

// Name names the handler.
func (h *Handler) Name() string { return "repos" }

// Manifest declares the two operations. Its own grant is empty: the body
// reads the store it is handed and dispatches nothing, so it needs no
// authority of its own (core rev 14: no default self-grant).
func (h *Handler) Manifest() types.HandlerManifestData {
	return types.HandlerManifestData{
		Pattern: HandlerPattern,
		Name:    "repos",
		Operations: map[string]types.HandlerOperationSpec{
			GetRequest:        {InputType: TypeGetRequest, OutputType: types.TypeContentGetResponse},
			GetVersionRequest: {InputType: TypeGetVersionRequest, OutputType: types.TypeContentGetResponse},
		},
		InternalScope: []types.GrantEntry{},
	}
}

// RegisterTypes registers nothing: the types are this convention's tags.
func (h *Handler) RegisterTypes(r *types.TypeRegistry) {}

// Handle dispatches the two operations.
func (h *Handler) Handle(_ context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if hctx == nil || hctx.Store == nil || hctx.LocationIndex == nil {
		return handler.NewErrorResponse(500, "internal_error", "missing store")
	}
	if req.Operation != GetRequest && req.Operation != GetVersionRequest {
		return handler.NewErrorResponse(501, "unsupported_operation", "app/repos serves get-request and get-version-request")
	}
	eff := hctx.EffectiveTargets()
	if len(eff) != 1 {
		return handler.NewErrorResponse(400, "path_required", "app/repos:"+req.Operation+" names one resource: the file's path")
	}
	path := eff[0]
	var blob, version hash.Hash
	var hashes []hash.Hash
	switch req.Operation {
	case GetRequest:
		var p GetRequestData
		if req.Params.Type != TypeGetRequest || ecf.Decode(req.Params.Data, &p) != nil || p.BlobHash.IsZero() || p.Hashes == nil {
			return handler.NewErrorResponse(400, "invalid_params", "get-request is "+TypeGetRequest+" naming a blob_hash and its hashes")
		}
		blob, hashes = p.BlobHash, p.Hashes
	default:
		var p GetVersionRequestData
		if req.Params.Type != TypeGetVersionRequest || ecf.Decode(req.Params.Data, &p) != nil || p.Version.IsZero() || p.BlobHash.IsZero() || p.Hashes == nil {
			return handler.NewErrorResponse(400, "invalid_params", "get-version-request is "+TypeGetVersionRequest+" naming a version, a blob_hash and its hashes")
		}
		blob, hashes, version = p.BlobHash, p.Hashes, p.Version
	}
	me := string(hctx.LocalPeerID)
	load := func(p string) (entity.Entity, bool) {
		hh, ok := hctx.LocationIndex.Get(p)
		if !ok {
			return entity.Entity{}, false
		}
		return hctx.Store.Get(hh)
	}
	// 1. Under a listed repository's prefix.
	repo, ok := repositoryAt(load, me, path)
	if !ok {
		return handler.NewErrorResponse(404, "not_found", "no repository file at that path")
	}
	prefix := VersionedPrefix(me, repo)
	// 2. The entry at the path: bound now, or in version's tree.
	var record entity.Entity
	if version.IsZero() {
		if record, ok = load(path); !ok {
			return handler.NewErrorResponse(404, "not_found", "no repository file at that path")
		}
	} else {
		if record, ok = entryInVersion(hctx, prefix, version, strings.TrimPrefix(path, prefix)); !ok {
			return notServed(hashes)
		}
	}
	entry, err := filebundle.Decode(record)
	if err != nil || entry.Kind != filebundle.KindFile {
		if version.IsZero() {
			return handler.NewErrorResponse(404, "not_found", "no repository file at that path")
		}
		return notServed(hashes)
	}
	// 3. It names the blob asked; 4. its bytes were admitted for it here.
	if entry.Content != blob || !h.admitted.Has(prefix, record.ContentHash) {
		return notServed(hashes)
	}
	return serveAdmitted(hctx, blob, hashes)
}

// entryInVersion is the entity at rel in version's tree, when version is in
// prefix's history (§13f.1 get-version-request items 1 and 2).
func entryInVersion(hctx *handler.HandlerContext, prefix string, version hash.Hash, rel string) (entity.Entity, bool) {
	if !revision.InHistory(hctx, prefix, version) {
		return entity.Entity{}, false
	}
	ve, ok := hctx.Store.Get(version)
	if !ok {
		return entity.Entity{}, false
	}
	vd, err := types.RevisionEntryDataFromEntity(ve)
	if err != nil {
		return entity.Entity{}, false
	}
	at, found, err := tree.TrieGet(hctx.Store, vd.Root, rel)
	if err != nil || !found || types.IsDeletionMarker(at) {
		return entity.Entity{}, false
	}
	return hctx.Store.Get(at)
}

// repositoryAt is the repository me's catalog lists whose versioned prefix
// holds path.
func repositoryAt(load func(string) (entity.Entity, bool), me, path string) (Repo, bool) {
	cat, ok := load("/" + me + "/" + CatalogKey())
	if !ok {
		return Repo{}, false
	}
	_, rows, err := ReadCatalog(cat)
	if err != nil {
		return Repo{}, false
	}
	for _, r := range rows {
		if r.Entry == nil {
			continue
		}
		rec, ok := load("/" + me + "/" + RepoKey(r.Entry.ID))
		if !ok {
			continue
		}
		repo, err := RepoFromEntity(rec)
		if err != nil {
			continue
		}
		if strings.HasPrefix(path, PrefixDir(me, repo)) {
			return repo, true
		}
	}
	return Repo{}, false
}

// notServed is every hash asked, missing: the answer for a blob step 1 did
// not admit and for one this peer does not hold. The same answer on purpose.
func notServed(hashes []hash.Hash) (*handler.Response, error) {
	res, err := types.ContentGetResponseData{Found: []hash.Hash{}, Missing: append([]hash.Hash{}, hashes...)}.ToEntity()
	if err != nil {
		return nil, err
	}
	return &handler.Response{Status: 200, Result: res}, nil
}

// serveAdmitted is §4.4 step 2 and the answer within the frame budget, for a
// blob step 1 admitted at the request's resource.
func serveAdmitted(hctx *handler.HandlerContext, blobHash hash.Hash, hashes []hash.Hash) (*handler.Response, error) {
	blobEnt, ok := hctx.Store.Get(blobHash)
	if !ok {
		return notServed(hashes)
	}
	blob, err := content.DecodeWellFormed(blobEnt)
	if err != nil {
		return handler.NewErrorResponse(500, "storage_error", "the blob is held and does not decode: "+err.Error())
	}
	inBlob := map[hash.Hash]bool{blobHash: true}
	for _, c := range blob.Chunks {
		inBlob[c] = true
	}
	split := handler.NewBudgetSplit(handler.FrameBudget(hctx), len(hashes))
	included := map[hash.Hash]entity.Entity{}
	for _, hh := range hashes {
		if !inBlob[hh] {
			split.NotServed(hh)
			continue
		}
		if split.Overflowed() {
			split.Defer(hh)
			continue
		}
		e, ok := hctx.Store.Get(hh)
		if !ok {
			split.NotServed(hh)
			continue
		}
		raw, err := ecf.Encode(e)
		if err != nil {
			return nil, err
		}
		if split.Offer(hh, uint64(len(raw))) {
			included[hh] = e
		}
	}
	res, err := types.ContentGetResponseData{
		Found: split.Found, Missing: split.Missing, Deferred: split.Deferred, TooLarge: split.TooLarge,
	}.ToEntity()
	if err != nil {
		return nil, err
	}
	return &handler.Response{Status: 200, Result: res, Included: included}, nil
}
