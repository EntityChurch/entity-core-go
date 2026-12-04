package localfiles

import (
	"os"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/content"
	"go.entitychurch.org/entity-core-go/ext/content/chunker"

	"github.com/fxamacker/cbor/v2"
)

// TypeAppFile is the record bound at every path under a mapped prefix
// (DOMAIN-LOCAL-FILES v1.6 DRAFT 4 §11a L-1, APP-CONVENTION-FILES F-2).
// local/files/file stays the shape of a read and write RESULT only and is
// never bound.
const TypeAppFile = "app/files/file"

// AppFileData is F-2's file record: its bytes, and nothing a disk observed.
// The name is the last segment of the path it is bound at. MediaType and
// ModifiedAt are declarations: a media type only where a writer declared
// one (never an extension guess), and the writer's time, which a bridge
// indexing a disk-only file takes from the disk once, when it indexes new
// bytes. What the disk observed (mtime, inode, the chunk boundaries) stays
// in the host-local stat cache.
type AppFileData struct {
	Content    hash.Hash `cbor:"content"`
	Size       uint64    `cbor:"size"`
	MediaType  *string   `cbor:"media_type,omitempty"`
	ModifiedAt *uint64   `cbor:"modified_at,omitempty"`
}

func (d AppFileData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeAppFile, cbor.RawMessage(raw))
}

func AppFileDataFromEntity(e entity.Entity) (AppFileData, error) {
	if err := requireType(e, TypeAppFile); err != nil {
		return AppFileData{}, err
	}
	var d AppFileData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return AppFileData{}, err
	}
	return d, nil
}

// fileContent is the blob a bound file record names. It reads an
// app/files/file and, as a reader only, a v1.5 local/files/file a peer that
// has not built L-1 still binds; this handler never binds the latter.
func fileContent(e entity.Entity) (hash.Hash, bool) {
	switch e.Type {
	case TypeAppFile:
		d, err := AppFileDataFromEntity(e)
		return d.Content, err == nil && !d.Content.IsZero()
	case TypeFile:
		d, err := FileDataFromEntity(e)
		return d.Content, err == nil && !d.Content.IsZero()
	}
	return hash.Hash{}, false
}

// boundBlob is the blob of the file record bound at treePath: what L-2
// compares a disk's bytes against. held reports whether this peer holds that
// blob, and so knows its chunking; a follower routinely binds a merged
// record before its bytes arrive (F-14), and then bd is the local default.
func boundBlob(cs store.ContentStore, li store.LocationIndex, treePath string) (bh hash.Hash, bd types.ContentBlobData, bound bool) {
	if cs == nil || li == nil {
		return hash.Hash{}, types.ContentBlobData{}, false
	}
	fh, ok := li.Get(treePath)
	if !ok {
		return hash.Hash{}, types.ContentBlobData{}, false
	}
	fe, ok := cs.Get(fh)
	if !ok {
		return hash.Hash{}, types.ContentBlobData{}, false
	}
	bh, ok = fileContent(fe)
	if !ok {
		return hash.Hash{}, types.ContentBlobData{}, false
	}
	bd = types.ContentBlobData{Chunking: types.ChunkingFastCDC, ChunkSize: types.DefaultChunkSize}
	if be, held := cs.Get(bh); held && be.Type == types.TypeContentBlob {
		var got types.ContentBlobData
		if ecf.Decode(be.Data, &got) == nil && got.ChunkSize != 0 {
			bd = got
		}
	}
	return bh, bd, true
}

// chunkRanges chunks data the way a blob declares it was chunked.
func chunkRanges(data []byte, chunking, chunkSize uint64) []chunker.ChunkRange {
	if chunking == types.ChunkingFixed {
		return chunker.ChunkFixed(data, chunkSize)
	}
	return chunker.ChunkFastCDC(data, chunkSize)
}

// blobHashOf is the blob hash data has under one chunking and chunk size.
func blobHashOf(data []byte, chunking, chunkSize uint64) (hash.Hash, error) {
	blobEnt, _, err := content.BuildBlob(data, chunkRanges(data, chunking, chunkSize), chunking, chunkSize)
	if err != nil {
		return hash.Hash{}, err
	}
	return blobEnt.ContentHash, nil
}

// unchangedOnDisk is L-2 / F-3 for a file on disk: its bytes, chunked with
// the bound blob's OWN chunking and chunk_size (never a local default), hash
// to the content of the record already bound at the path. A blob this peer
// does not hold is compared at the local default, which is right whenever
// the writer used it; otherwise the file is re-indexed, as before L-2. The
// stat cache answers when it can.
func unchangedOnDisk(cache *statCache, cs store.ContentStore, li store.LocationIndex, treePath, fsPath string) bool {
	bound, bd, ok := boundBlob(cs, li, treePath)
	if !ok {
		return false
	}
	got, err := diskBlobHash(cache, fsPath, bd.Chunking, bd.ChunkSize)
	return err == nil && got == bound
}

// unchangedBytes is L-2 / F-3 for bytes already in hand: built is their blob
// at the local default, and the bound blob's own chunking is tried only when
// it differs from that.
func unchangedBytes(cs store.ContentStore, li store.LocationIndex, treePath string, raw []byte, built hash.Hash) bool {
	bound, bd, ok := boundBlob(cs, li, treePath)
	if !ok {
		return false
	}
	if bound == built {
		return true
	}
	if bd.Chunking == types.ChunkingFastCDC && bd.ChunkSize == types.DefaultChunkSize {
		return false
	}
	got, err := blobHashOf(raw, bd.Chunking, bd.ChunkSize)
	return err == nil && got == bound
}

// bindFileRecord binds the app/files/file record for new bytes at treePath
// (L-1) through the handler context, so the tree's own effects run.
func bindFileRecord(hctx *handler.HandlerContext, treePath string, rec AppFileData, operation string) error {
	re, err := rec.ToEntity()
	if err != nil {
		return err
	}
	rh, err := hctx.Store.Put(re)
	if err != nil {
		return err
	}
	_, err = hctx.TreeSet(treePath, rh, operation)
	return err
}

// diskBlobHash is the blob hash of the file at fsPath under one chunking,
// from the stat cache on a hit and by a rechunk otherwise.
func diskBlobHash(cache *statCache, fsPath string, chunking, chunkSize uint64) (hash.Hash, error) {
	info, err := os.Stat(fsPath)
	if err != nil {
		return hash.Hash{}, err
	}
	if cache != nil {
		if bh, ok := cache.Lookup(fsPath, info, chunking, chunkSize); ok {
			return bh, nil
		}
	}
	raw, err := os.ReadFile(fsPath)
	if err != nil {
		return hash.Hash{}, err
	}
	bh, err := blobHashOf(raw, chunking, chunkSize)
	if err != nil {
		return hash.Hash{}, err
	}
	if cache != nil {
		cache.Update(fsPath, info, bh, chunking, chunkSize)
	}
	return bh, nil
}

// diskModifiedAt is the disk's modification time in ms, the declaration
// F-2 lets a bridge take for bytes nobody else wrote.
func diskModifiedAt(info os.FileInfo) *uint64 {
	if info == nil {
		return nil
	}
	mt := uint64(info.ModTime().UnixMilli())
	return &mt
}
