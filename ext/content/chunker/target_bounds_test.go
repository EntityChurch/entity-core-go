package chunker

import (
	"math/rand"
	"testing"
	"time"
)

// chunkWithin runs ChunkFastCDC and aborts the whole test binary if it has
// not returned in time. A chunker that never advances appends forever, and
// a t.Fatal would leave it allocating on its goroutine: the panic is what
// keeps this test from exhausting the machine's memory when it fails.
func chunkWithin(data []byte, target uint64) []ChunkRange {
	done := make(chan []ChunkRange, 1)
	go func() { done <- ChunkFastCDC(data, target) }()
	select {
	case out := <-done:
		return out
	case <-time.After(250 * time.Millisecond):
		panic("ChunkFastCDC did not return: the boundary scan is not advancing")
	}
}

// TestChunkFastCDCZeroTargetReturnsNil: §3.6.2 derives nothing from a zero
// target. ChunkFastCDC refuses it the way ChunkFixed refuses a zero size,
// instead of scanning with all-zero parameters and never advancing.
func TestChunkFastCDCZeroTargetReturnsNil(t *testing.T) {
	data := make([]byte, 4096)
	rand.New(rand.NewSource(7)).Read(data)
	if got := chunkWithin(data, 0); got != nil {
		t.Fatalf("ChunkFastCDC(data, 0) = %d ranges, want nil", len(got))
	}
}

// TestChunkFastCDCRefusesOutsideItsDomain is CS-1 (CONTENT 3.9 §3.6.2 *Domain*):
// FastCDC at a target of 0, 1, 2, 3 or ≥ 2^62 is refused promptly.
func TestChunkFastCDCRefusesOutsideItsDomain(t *testing.T) {
	data := make([]byte, 4096)
	rand.New(rand.NewSource(7)).Read(data)
	for _, target := range []uint64{1, 2, 3, 1 << 62, 1<<64 - 1} {
		if got := chunkWithin(data, target); got != nil {
			t.Fatalf("ChunkFastCDC(data, %d) = %d ranges, want nil (outside 4 ≤ target < 2^62)", target, len(got))
		}
		if p := DeriveFastCDC(target); p != (FastCDCParams{}) {
			t.Fatalf("DeriveFastCDC(%d) = %+v, want no parameters", target, p)
		}
	}
	if got := chunkWithin(data, 1<<62-1); len(got) != 1 {
		t.Fatalf("ChunkFastCDC(data, 2^62 − 1) = %d ranges, want the input as one range", len(got))
	}
}

// TestChunkFastCDCSmallTargetsCover: every target the derivation accepts,
// down to 4, yields ranges that tile the input with no empty range.
func TestChunkFastCDCSmallTargetsCover(t *testing.T) {
	data := make([]byte, 2048)
	rand.New(rand.NewSource(11)).Read(data)
	for _, target := range []uint64{4, 5, 7, 8, 64, 1000, 4096} {
		ranges := chunkWithin(data, target)
		next := uint64(0)
		for i, r := range ranges {
			if r.Start != next || r.End <= r.Start {
				t.Fatalf("target %d: range %d = [%d,%d), want start %d and non-empty", target, i, r.Start, r.End, next)
			}
			next = r.End
		}
		if next != uint64(len(data)) {
			t.Fatalf("target %d: ranges cover %d of %d bytes", target, next, len(data))
		}
	}
}
