package validate

import (
	"crypto/sha256"
	"encoding/binary"
)

// ocGenerate is the chunker check set's input generator, sha256-ctr(seed, n):
// the first n bytes of
//
//	SHA-256(S ‖ be64(0)) ‖ SHA-256(S ‖ be64(1)) ‖ SHA-256(S ‖ be64(2)) ‖ …
//
// where S is the UTF-8 bytes of seed and be64(i) is i as an 8-byte big-endian
// unsigned integer. Every implementation has SHA-256, so a third one computes
// the same bytes from the seed without running this code, and the stream is
// seekable (block i alone gives bytes 32i..32i+31). It is also what a row uses
// for bytes that must not repeat: no two seeds share a chunk.
func ocGenerate(seed string, n int) []byte {
	out := make([]byte, 0, n+sha256.Size)
	var ctr [8]byte
	for i := uint64(0); len(out) < n; i++ {
		binary.BigEndian.PutUint64(ctr[:], i)
		h := sha256.New()
		h.Write([]byte(seed))
		h.Write(ctr[:])
		out = h.Sum(out)
	}
	return out[:n]
}
