package content

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/content/chunker"
)

// BuildBlob constructs the blob + chunk entities for the given input
// bytes using the supplied chunk ranges (produced by chunker.ChunkFixed
// or chunker.ChunkFastCDC). Returns the blob entity and the chunk
// entities in iteration order; callers persist them via ContentStore.Put
// (StoreBlob does both, store-only; see it before using it).
//
// chunking identifies the algorithm used (§2.1): ChunkingFixed (0) or
// ChunkingFastCDC (1). chunkSize is the algorithm's target/configured
// chunk size — recorded in the blob's chunk_size field. For FastCDC, the
// effective chunk sizes vary; chunkSize is the target_size from §3.6.2.
func BuildBlob(
	data []byte,
	ranges []chunker.ChunkRange,
	chunking uint64,
	chunkSize uint64,
) (entity.Entity, []entity.Entity, error) {
	if err := checkRangesCover(ranges, uint64(len(data))); err != nil {
		return entity.Entity{}, nil, err
	}
	chunkEntities := make([]entity.Entity, 0, len(ranges))
	chunkHashes := make([]hash.Hash, 0, len(ranges))
	// Non-nil from the start: empty content is `sizes: []`, never null or
	// absent (CONTENT 3.9 §1.3, §2.1).
	sizes := make([]uint64, 0, len(ranges))

	for _, r := range ranges {
		payload := make([]byte, r.End-r.Start)
		copy(payload, data[r.Start:r.End])

		chunkData := types.ContentChunkData{Payload: payload}
		chunkEnt, err := chunkData.ToEntity()
		if err != nil {
			return entity.Entity{}, nil, err
		}
		chunkEntities = append(chunkEntities, chunkEnt)
		chunkHashes = append(chunkHashes, chunkEnt.ContentHash)
		sizes = append(sizes, r.End-r.Start)
	}

	blobData := types.ContentBlobData{
		TotalSize: uint64(len(data)),
		ChunkSize: chunkSize,
		Chunking:  chunking,
		Chunks:    chunkHashes,
		Sizes:     sizes,
	}
	if err := CheckWellFormed(blobData); err != nil {
		return entity.Entity{}, nil, err
	}
	blobEnt, err := blobData.ToEntity()
	if err != nil {
		return entity.Entity{}, nil, err
	}
	return blobEnt, chunkEntities, nil
}

// BuildCanonical is the one way a producer turns bytes into a blob
// (EXTENSION-CONTENT 3.9 §1.3, the canonical blob): FastCDC/NC2
// (`chunking: 1`) at the 1 MiB target, whatever the content's size, kind or
// handler, with each chunk's size recorded (§2.1 `sizes`). Empty content is
// a blob with no chunks (§1.3).
//
// BuildBlob stays for the reader that chunks again at a blob's own declared
// pair (CONTENT 3.9 §3.3, LOCAL-FILES 1.6 §5.5); nothing that WRITES content calls
// it. cmd/internal/hygiene.TestBlobProducersAreCanonical holds that line.
func BuildCanonical(data []byte) (entity.Entity, []entity.Entity, error) {
	return BuildBlob(data, chunker.ChunkFastCDC(data, types.DefaultChunkSize), types.ChunkingFastCDC, types.DefaultChunkSize)
}

// CanonicalBlobHashIn is the hash, in content-hash format alg, of the
// canonical blob BuildCanonical would make of data, its chunks hashed in the
// same format. Nothing is stored: it is how a peer derives a key that must
// meet another peer's (derive-to-meet, e.g. a floor-format key on a peer of
// another home format), and how a reader checks a blob it was handed is the
// canonical one for bytes it holds.
func CanonicalBlobHashIn(alg byte, data []byte) (hash.Hash, error) {
	ranges := chunker.ChunkFastCDC(data, types.DefaultChunkSize)
	if err := checkRangesCover(ranges, uint64(len(data))); err != nil {
		return hash.Hash{}, err
	}
	chunks := make([]hash.Hash, 0, len(ranges))
	sizes := make([]uint64, 0, len(ranges))
	for _, r := range ranges {
		raw, err := ecf.Encode(types.ContentChunkData{Payload: data[r.Start:r.End]})
		if err != nil {
			return hash.Hash{}, err
		}
		ch, err := hash.ComputeFormat(alg, types.TypeContentChunk, raw)
		if err != nil {
			return hash.Hash{}, err
		}
		chunks = append(chunks, ch)
		sizes = append(sizes, r.End-r.Start)
	}
	raw, err := ecf.Encode(types.ContentBlobData{TotalSize: uint64(len(data)), ChunkSize: types.DefaultChunkSize, Chunking: types.ChunkingFastCDC, Chunks: chunks, Sizes: sizes})
	if err != nil {
		return hash.Hash{}, err
	}
	return hash.ComputeFormat(alg, types.TypeContentBlob, raw)
}

// StoreCanonical is BuildCanonical, writing the blob and its chunks to the
// content store and nothing else (StoreBlob's caveat applies: store-only
// content is not servable through system/content:get).
func StoreCanonical(data []byte, contentStore store.ContentStore) (hash.Hash, error) {
	blobEnt, chunkEntities, err := BuildCanonical(data)
	if err != nil {
		return hash.Hash{}, err
	}
	for _, c := range chunkEntities {
		if _, err := contentStore.Put(c); err != nil {
			return hash.Hash{}, err
		}
	}
	return contentStore.Put(blobEnt)
}

// ErrMalformedBlob is CONTENT 3.9 §2.1's malformed blob (§3.8's internal
// predicate `malformed_blob`, never a wire code). A consumer MUST NOT use a
// malformed blob for chunk selection or reassembly.
var ErrMalformedBlob = errors.New("malformed_blob")

// ErrChunkSizeMismatch is §3.3's `size_mismatch` used per chunk: a
// chunk whose payload length is not the blob's sizes[i]. An internal
// predicate, never a wire code.
var ErrChunkSizeMismatch = errors.New("size_mismatch")

// CheckWellFormed is CONTENT 3.9 §2.1's well-formedness (*Well-formed*):
// sizes present, one per chunk, every size at least 1, and the sizes sum to
// total_size; a fixed-size blob (`chunking: 0`) also has every non-final
// size equal to chunk_size. Nothing else about the declared pair is judged
// here: a reader accepts any pair (§1.3), and the pair is its author's claim
// (§3.3).
func CheckWellFormed(b types.ContentBlobData) error {
	if b.Sizes == nil {
		return fmt.Errorf("%w: no sizes (not a v3.9 blob)", ErrMalformedBlob)
	}
	if len(b.Sizes) != len(b.Chunks) {
		return fmt.Errorf("%w: %d sizes for %d chunks", ErrMalformedBlob, len(b.Sizes), len(b.Chunks))
	}
	var sum uint64
	for i, s := range b.Sizes {
		if s == 0 {
			return fmt.Errorf("%w: sizes[%d] is 0", ErrMalformedBlob, i)
		}
		if sum+s < sum {
			return fmt.Errorf("%w: sizes overflow at %d", ErrMalformedBlob, i)
		}
		sum += s
		if b.Chunking == types.ChunkingFixed && i < len(b.Sizes)-1 && s != b.ChunkSize {
			return fmt.Errorf("%w: fixed-size blob's non-final sizes[%d] = %d, chunk_size %d", ErrMalformedBlob, i, s, b.ChunkSize)
		}
	}
	if sum != b.TotalSize {
		return fmt.Errorf("%w: sizes sum to %d, total_size %d", ErrMalformedBlob, sum, b.TotalSize)
	}
	return nil
}

// DecodeWellFormed decodes a system/content/blob entity and refuses it unless
// it is well-formed: the one door a consumer selects chunks or reassembles
// through.
func DecodeWellFormed(ent entity.Entity) (types.ContentBlobData, error) {
	if ent.Type != types.TypeContentBlob {
		return types.ContentBlobData{}, fmt.Errorf("%w: type %q is not %s", ErrMalformedBlob, ent.Type, types.TypeContentBlob)
	}
	var b types.ContentBlobData
	if err := ecf.Decode(ent.Data, &b); err != nil {
		return types.ContentBlobData{}, fmt.Errorf("%w: %v", ErrMalformedBlob, err)
	}
	if err := CheckWellFormed(b); err != nil {
		return types.ContentBlobData{}, err
	}
	return b, nil
}

// CheckChunk is §3.3's per-chunk length check, which §3.3 requires of
// every chunk a ranged reader receives: len(payload) == sizes[i].
func CheckChunk(b types.ContentBlobData, i int, payload []byte) error {
	if i < 0 || i >= len(b.Sizes) {
		return fmt.Errorf("%w: chunk index %d outside %d sizes", ErrMalformedBlob, i, len(b.Sizes))
	}
	if uint64(len(payload)) != b.Sizes[i] {
		return fmt.Errorf("%w: chunk %d holds %d bytes, sizes[%d] = %d", ErrChunkSizeMismatch, i, len(payload), i, b.Sizes[i])
	}
	return nil
}

// ChunkSpan is one chunk §3.8's chunks_covering selects: its index in the
// blob's chunk list and the byte offset it starts at.
type ChunkSpan struct {
	Index int
	Start uint64
}

// ChunksCovering is CONTENT 3.9 §3.8's chunks_covering (Reference): every
// chunk that overlaps [offset, min(offset+length, total_size)), in order. A
// zero length, or an offset at or past the end, selects none; a range past
// the end is clamped. A malformed blob is refused (ErrMalformedBlob): offsets
// are trusted only from a size list the blob hash covers.
func ChunksCovering(b types.ContentBlobData, offset, length uint64) ([]ChunkSpan, error) {
	if err := CheckWellFormed(b); err != nil {
		return nil, err
	}
	if length == 0 || offset >= b.TotalSize {
		return []ChunkSpan{}, nil
	}
	stop := b.TotalSize
	if length < b.TotalSize-offset {
		stop = offset + length
	}
	out := []ChunkSpan{}
	var start uint64
	for i, s := range b.Sizes {
		end := start + s
		if start >= stop {
			break
		}
		if end > offset {
			out = append(out, ChunkSpan{Index: i, Start: start})
		}
		start = end
	}
	return out, nil
}

// checkRangesCover refuses chunk ranges that do not tile [0, n) exactly, in
// order, with no empty range. A chunker given parameters it cannot use
// returns nil; without this check that nil would build a blob whose
// total_size names bytes none of its chunks hold.
func checkRangesCover(ranges []chunker.ChunkRange, n uint64) error {
	next := uint64(0)
	for i, r := range ranges {
		if r.Start != next || r.End <= r.Start || r.End > n {
			return fmt.Errorf("content: chunk range %d [%d,%d) does not continue the cover of %d bytes at %d", i, r.Start, r.End, n, next)
		}
		next = r.End
	}
	if next != n {
		return fmt.Errorf("content: chunk ranges cover %d of %d bytes", next, n)
	}
	return nil
}

// StoreBlob builds the blob + chunks and writes them to the content store,
// and does nothing else. Returns the blob's entity hash.
//
// ⚠ Store-only: content written this way is NOT servable. CONTENT §6.4.1 is
// one MUST with two parts — ingest into namespace P writes the content store
// AND binds each entity at its canonical path, BindingPath(P, H) — and
// system/content:get admits a hash only as bound under the namespace it is
// asked in (§6.4.2). A blob written by StoreBlob reads back from the local
// store and answers "not held" to every get, this peer's own included.
// To make content servable, dispatch system/content:ingest with the blob as
// the envelope root and its chunks in included (each chunk is bound too);
// that is the road whose tree writes run the tree's own effects.
//
// Persistence-by-default per §6.6 — the content store retains these until an
// out-of-band GC pass.
func StoreBlob(
	data []byte,
	ranges []chunker.ChunkRange,
	chunking uint64,
	chunkSize uint64,
	contentStore store.ContentStore,
) (hash.Hash, error) {
	blobEnt, chunkEntities, err := BuildBlob(data, ranges, chunking, chunkSize)
	if err != nil {
		return hash.Hash{}, err
	}
	for _, c := range chunkEntities {
		if _, err := contentStore.Put(c); err != nil {
			return hash.Hash{}, err
		}
	}
	return contentStore.Put(blobEnt)
}

// BindingPath is CONTENT §6.4.2's canonical path for hash h in namespace:
// "{namespace}/{hex}", where hex is the FULL 66-char content_hash wire form
// (format byte + digest, V7 §3.5), never the 64-char digest alone. An
// ingest binds here and a get resolves here; a composer that writes the
// binding itself must use this, or its content is silently unservable.
func BindingPath(namespace string, h hash.Hash) string {
	return strings.TrimRight(namespace, "/") + "/" + hex.EncodeToString(h.Bytes())
}

// Reassemble loads a blob's full closure from the local content store
// and returns the concatenated payload bytes. Per CONTENT v3.6 §3.4,
// reassembly is byte-concatenation in chunks-list order; FastCDC is
// symmetric and produces no boundary metadata to interpret.
//
// Reassemble is substrate-internal trusted code per L10 framing — it
// reads from the local content store after closure completion. The
// cap-checked wrapper (EnsureClosure) guards the closure-completion
// side; reassembly itself is a pure local function with no protocol
// surface. Callers MUST ensure the closure is locally complete (e.g.
// via EnsureClosure) before calling Reassemble.
//
// SDK-EXTENSION-OPERATIONS v0.8 §11 pins this location: Go's Reassemble
// lives publicly in ext/content/builder.go.
func Reassemble(cs store.ContentStore, blobHash hash.Hash) ([]byte, error) {
	blobEnt, ok := cs.Get(blobHash)
	if !ok {
		return nil, fmt.Errorf("reassemble: blob entity not in local store: %s", blobHash)
	}
	if blobEnt.Type != types.TypeContentBlob {
		return nil, fmt.Errorf("reassemble: hash %s does not refer to a blob (got type %q)", blobHash, blobEnt.Type)
	}
	blob, err := DecodeWellFormed(blobEnt)
	if err != nil {
		return nil, fmt.Errorf("reassemble: %w", err)
	}
	buf := make([]byte, 0, blob.TotalSize)
	for i, chunkHash := range blob.Chunks {
		ent, ok := cs.Get(chunkHash)
		if !ok {
			return nil, fmt.Errorf("reassemble: chunk %d (%s) missing from local store", i, chunkHash)
		}
		var chunk types.ContentChunkData
		if err := ecf.Decode(ent.Data, &chunk); err != nil {
			return nil, fmt.Errorf("reassemble: decode chunk %d: %w", i, err)
		}
		if err := CheckChunk(blob, i, chunk.Payload); err != nil {
			return nil, fmt.Errorf("reassemble: %w", err)
		}
		buf = append(buf, chunk.Payload...)
	}
	if uint64(len(buf)) != blob.TotalSize {
		return nil, fmt.Errorf("reassemble: size %d does not match blob total_size %d", len(buf), blob.TotalSize)
	}
	return buf, nil
}
