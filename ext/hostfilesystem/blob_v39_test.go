package hostfilesystem

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestV39_AContentModeWriteOfAMalformedBlobWritesNothing is CONTENT 3.9
// §2.1 at the file bridge: a consumer MUST NOT reassemble a malformed blob (sizes
// absent, one missing, a wrong sum), and a ranged-or-not reader checks every
// chunk's length against sizes[i]. Each is refused 400 invalid_params at
// admission, persists nothing it was supplied, and leaves no file.
func TestV39_AContentModeWriteOfAMalformedBlobWritesNothing(t *testing.T) {
	f := newContentWriteFixture(t, "x\n")
	c1, _ := types.ContentChunkData{Payload: []byte("ab")}.ToEntity()
	c2, _ := types.ContentChunkData{Payload: []byte("c")}.ToEntity()
	chunks := []hash.Hash{c1.ContentHash, c2.ContentHash}
	cases := []struct {
		name    string
		sizes   []uint64
		total   uint64
		refused bool
	}{
		{"no sizes", nil, 3, true},
		{"a size missing", []uint64{3}, 3, true},
		{"wrong sum", []uint64{2, 2}, 3, true},
		{"a chunk of the wrong length", []uint64{1, 2}, 3, true},
	}
	for i, c := range cases {
		blobE, err := types.ContentBlobData{TotalSize: c.total, Chunking: types.ChunkingFastCDC,
			ChunkSize: types.DefaultChunkSize, Chunks: chunks, Sizes: c.sizes}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		name := "v39-" + string(rune('a'+i)) + ".txt"
		inc := map[hash.Hash]entity.Entity{blobE.ContentHash: blobE, c1.ContentHash: c1, c2.ContentHash: c2}
		resp := f.write(writerCap(t), inc, name, blobE.ContentHash)
		if resp.Status == 200 {
			t.Errorf("%s: 200 — the blob was reassembled", c.name)
		}
		if c.refused {
			if resp.Status != 400 || errCode(resp) != "invalid_params" {
				t.Errorf("%s: %d/%q, want 400/invalid_params (refused at admission)", c.name, resp.Status, errCode(resp))
			}
			if _, held := f.hctx.Store.Get(blobE.ContentHash); held {
				t.Errorf("%s: the refused write persisted the supplied blob", c.name)
			}
		}
		if f.onDisk(name) {
			t.Errorf("%s: a file was written", c.name)
		}
	}
	// Control: the same chunks under a well-formed blob land.
	good, _ := types.ContentBlobData{TotalSize: 3, Chunking: types.ChunkingFastCDC,
		ChunkSize: types.DefaultChunkSize, Chunks: chunks, Sizes: []uint64{2, 1}}.ToEntity()
	inc := map[hash.Hash]entity.Entity{good.ContentHash: good, c1.ContentHash: c1, c2.ContentHash: c2}
	if resp := f.write(writerCap(t), inc, "v39-good.txt", good.ContentHash); resp.Status != 200 || !f.onDisk("v39-good.txt") {
		t.Fatalf("control: %d/%q, on disk %v", resp.Status, errCode(resp), f.onDisk("v39-good.txt"))
	}
}
