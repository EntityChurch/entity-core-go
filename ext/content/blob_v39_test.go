package content

import (
	"bytes"
	"errors"
	"reflect"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/content/chunker"

	"github.com/fxamacker/cbor/v2"
)

// EXTENSION-CONTENT 3.9 §1.3 (the canonical blob, empty content) and §2.1
// (`sizes`, *Well-formed*), §3.3 and §3.4, at the producer and at the reader.
// Folded at arch 8b05434 from the blob-sizes proposal's R1 and the
// one-chunker proposal's OC1/OC4.

// TestCanonicalEmptyContentIsABlobWithNoChunks is §1.3/§2.1: empty content is
// `chunks: []` and `sizes: []`, both PRESENT (0x80), never null or absent.
func TestCanonicalEmptyContentIsABlobWithNoChunks(t *testing.T) {
	blob, chunks, err := BuildCanonical(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(chunks) != 0 {
		t.Fatalf("%d chunks for empty content", len(chunks))
	}
	var m map[string]cbor.RawMessage
	if err := ecf.Decode(blob.Data, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"chunks", "sizes"} {
		if !bytes.Equal(m[k], []byte{0x80}) {
			t.Errorf("%s encodes as % x, want 80 (a present empty array)", k, []byte(m[k]))
		}
	}
	var b types.ContentBlobData
	if err := ecf.Decode(blob.Data, &b); err != nil {
		t.Fatal(err)
	}
	if b.TotalSize != 0 || b.Chunking != types.ChunkingFastCDC || b.ChunkSize != types.DefaultChunkSize {
		t.Errorf("empty canonical blob = %+v", b)
	}
	if err := CheckWellFormed(b); err != nil {
		t.Errorf("the empty canonical blob is not well-formed: %v", err)
	}
}

// TestBuildBlobRecordsEachChunksSize is §2.1: sizes[i] is the length of
// the chunk chunks[i] names, for the canonical producer and any declared pair.
func TestBuildBlobRecordsEachChunksSize(t *testing.T) {
	data := make([]byte, 5*1024*1024+3)
	for i := range data {
		data[i] = byte(i*131 + i/977)
	}
	blob, chunks, err := BuildCanonical(data)
	if err != nil {
		t.Fatal(err)
	}
	var b types.ContentBlobData
	if err := ecf.Decode(blob.Data, &b); err != nil {
		t.Fatal(err)
	}
	ranges := chunker.ChunkFastCDC(data, types.DefaultChunkSize)
	if len(b.Sizes) != len(ranges) || len(chunks) != len(ranges) {
		t.Fatalf("%d sizes, %d chunks, %d ranges", len(b.Sizes), len(chunks), len(ranges))
	}
	for i, r := range ranges {
		if b.Sizes[i] != r.End-r.Start {
			t.Errorf("sizes[%d] = %d, the chunk is %d bytes", i, b.Sizes[i], r.End-r.Start)
		}
	}
	fixed, _, err := BuildBlob(data, chunker.ChunkFixed(data, 1<<20), types.ChunkingFixed, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	var fb types.ContentBlobData
	_ = ecf.Decode(fixed.Data, &fb)
	if want := []uint64{1 << 20, 1 << 20, 1 << 20, 1 << 20, 1 << 20, 3}; !reflect.DeepEqual(fb.Sizes, want) {
		t.Errorf("fixed-size sizes = %v, want %v", fb.Sizes, want)
	}
}

// TestCheckWellFormed is §2.1 *Well-formed*: its three rules and the
// fixed-size rule.
func TestCheckWellFormed(t *testing.T) {
	h := func(b byte) hash.Hash { return hash.Hash{Algorithm: hash.AlgorithmSHA256, Digest: [64]byte{b}} }
	two := []hash.Hash{h(1), h(2)}
	cases := []struct {
		name string
		b    types.ContentBlobData
		ok   bool
	}{
		{"well-formed", types.ContentBlobData{TotalSize: 7, Chunking: 1, ChunkSize: 1 << 20, Chunks: two, Sizes: []uint64{3, 4}}, true},
		{"empty, sizes present", types.ContentBlobData{Chunking: 1, ChunkSize: 1 << 20, Chunks: []hash.Hash{}, Sizes: []uint64{}}, true},
		{"sizes absent", types.ContentBlobData{TotalSize: 7, Chunking: 1, ChunkSize: 1 << 20, Chunks: two}, false},
		{"empty, sizes absent", types.ContentBlobData{Chunking: 1, ChunkSize: 1 << 20, Chunks: []hash.Hash{}}, false},
		{"a size missing", types.ContentBlobData{TotalSize: 7, Chunking: 1, ChunkSize: 1 << 20, Chunks: two, Sizes: []uint64{7}}, false},
		{"a size of zero", types.ContentBlobData{TotalSize: 7, Chunking: 1, ChunkSize: 1 << 20, Chunks: two, Sizes: []uint64{7, 0}}, false},
		{"wrong sum", types.ContentBlobData{TotalSize: 8, Chunking: 1, ChunkSize: 1 << 20, Chunks: two, Sizes: []uint64{3, 4}}, false},
		{"sum overflows", types.ContentBlobData{TotalSize: 2, Chunking: 1, ChunkSize: 1 << 20, Chunks: two, Sizes: []uint64{^uint64(0), 3}}, false},
		{"fixed, non-final at chunk_size", types.ContentBlobData{TotalSize: 7, Chunking: 0, ChunkSize: 4, Chunks: two, Sizes: []uint64{4, 3}}, true},
		{"fixed, non-final not chunk_size", types.ContentBlobData{TotalSize: 7, Chunking: 0, ChunkSize: 4, Chunks: two, Sizes: []uint64{3, 4}}, false},
		{"any declared pair reads (§3.3)", types.ContentBlobData{TotalSize: 7, Chunking: 1, ChunkSize: 0, Chunks: two, Sizes: []uint64{3, 4}}, true},
	}
	for _, c := range cases {
		err := CheckWellFormed(c.b)
		if c.ok && err != nil {
			t.Errorf("%s: refused: %v", c.name, err)
		}
		if !c.ok && !errors.Is(err, ErrMalformedBlob) {
			t.Errorf("%s: err = %v, want ErrMalformedBlob", c.name, err)
		}
	}
}

// TestReassembleRefusesAMalformedBlobAndAChunkOfTheWrongLength: §2.1's and §3.3's two
// reader checks. A blob whose sizes sum right but place a byte wrongly
// (sizes [2, 1] over chunks of 1 and 2 bytes) is caught per chunk.
func TestReassembleRefusesAMalformedBlobAndAChunkOfTheWrongLength(t *testing.T) {
	cs := store.NewMemoryContentStore()
	c1, _ := types.ContentChunkData{Payload: []byte("a")}.ToEntity()
	c2, _ := types.ContentChunkData{Payload: []byte("bc")}.ToEntity()
	cs.Put(c1)
	cs.Put(c2)
	put := func(sizes []uint64) hash.Hash {
		b, err := types.ContentBlobData{TotalSize: 3, Chunking: 1, ChunkSize: 1 << 20,
			Chunks: []hash.Hash{c1.ContentHash, c2.ContentHash}, Sizes: sizes}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		h, _ := cs.Put(b)
		return h
	}
	if got, err := Reassemble(cs, put([]uint64{1, 2})); err != nil || string(got) != "abc" {
		t.Fatalf("control: %q, %v", got, err)
	}
	if _, err := Reassemble(cs, put(nil)); !errors.Is(err, ErrMalformedBlob) {
		t.Errorf("no sizes: err = %v, want ErrMalformedBlob", err)
	}
	if _, err := Reassemble(cs, put([]uint64{2, 2})); !errors.Is(err, ErrMalformedBlob) {
		t.Errorf("wrong sum: err = %v, want ErrMalformedBlob", err)
	}
	if _, err := Reassemble(cs, put([]uint64{2, 1})); !errors.Is(err, ErrChunkSizeMismatch) {
		t.Errorf("a chunk of the wrong length: err = %v, want ErrChunkSizeMismatch", err)
	}
}

// TestChunksCovering is §3.8 (CT-RANGE) over OC-6's sizes. These vectors are
// what two implementations' selections are compared on: ranges starting and
// ending on a boundary, one byte either side of one, zero length (none), at
// and past the end (none / clamped), and the whole blob.
func TestChunksCovering(t *testing.T) {
	sizes := []uint64{1060074, 2097152, 2097152, 1137212, 1312765, 824309, 1521540, 435556}
	b := types.ContentBlobData{TotalSize: 10485760, Chunking: 1, ChunkSize: 1 << 20, Sizes: sizes,
		Chunks: make([]hash.Hash, len(sizes))}
	for _, c := range ctRangeVectors {
		got, err := ChunksCovering(b, c.offset, c.length)
		if err != nil {
			t.Fatalf("(%d, %d): %v", c.offset, c.length, err)
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("chunks_covering(%d, %d) = %v, want %v", c.offset, c.length, got, c.want)
		}
	}
	b.Sizes = sizes[:7]
	if _, err := ChunksCovering(b, 0, 1); !errors.Is(err, ErrMalformedBlob) {
		t.Errorf("a malformed blob: err = %v, want ErrMalformedBlob", err)
	}
}

// ctRangeVectors are §3.8's CT-RANGE cases over OC-6 (boundaries 1060074,
// 3157226, 5254378, 6391590, 7704355, 8528664, 10050204, 10485760).
var ctRangeVectors = []struct {
	offset, length uint64
	want           []ChunkSpan
}{
	{0, 1, []ChunkSpan{{0, 0}}},
	{0, 1060074, []ChunkSpan{{0, 0}}},
	{0, 1060075, []ChunkSpan{{0, 0}, {1, 1060074}}},
	{1060073, 1, []ChunkSpan{{0, 0}}},
	{1060073, 2, []ChunkSpan{{0, 0}, {1, 1060074}}},
	{1060074, 1, []ChunkSpan{{1, 1060074}}},
	{3157225, 2097154, []ChunkSpan{{1, 1060074}, {2, 3157226}, {3, 5254378}}},
	{5000000, 0, []ChunkSpan{}},
	{10485759, 1, []ChunkSpan{{7, 10050204}}},
	{10485759, 1000, []ChunkSpan{{7, 10050204}}},
	{10485760, 1, []ChunkSpan{}},
	{20000000, 5, []ChunkSpan{}},
	{0, ^uint64(0), []ChunkSpan{{0, 0}, {1, 1060074}, {2, 3157226}, {3, 5254378}, {4, 6391590}, {5, 7704355}, {6, 8528664}, {7, 10050204}}},
}
