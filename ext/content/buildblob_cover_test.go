package content

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/content/chunker"
)

// TestBuildBlobRefusesRangesThatDoNotCover: a chunker that cannot use its
// parameters returns nil, and a blob built from nil would declare a
// total_size none of its chunks hold. BuildBlob refuses it, so a zero
// chunk size fails closed under both algorithms.
func TestBuildBlobRefusesRangesThatDoNotCover(t *testing.T) {
	data := []byte("twenty bytes of data")
	cases := map[string][]chunker.ChunkRange{
		"fixed at size 0": chunker.ChunkFixed(data, 0),
		"no ranges":       nil,
		"a gap":           {{Start: 0, End: 5}, {Start: 6, End: 20}},
		"short":           {{Start: 0, End: 19}},
		"an empty range":  {{Start: 0, End: 0}, {Start: 0, End: 20}},
		"past the end":    {{Start: 0, End: 21}},
	}
	for name, ranges := range cases {
		if _, _, err := BuildBlob(data, ranges, types.ChunkingFixed, 0); err == nil {
			t.Errorf("%s: BuildBlob accepted ranges that do not cover the data", name)
		}
	}
	if _, _, err := BuildBlob(data, chunker.ChunkFixed(data, 8), types.ChunkingFixed, 8); err != nil {
		t.Fatalf("a covering fixed chunking was refused: %v", err)
	}
	if _, _, err := BuildBlob(nil, nil, types.ChunkingFastCDC, types.DefaultChunkSize); err != nil {
		t.Fatalf("an empty blob was refused: %v", err)
	}
}
