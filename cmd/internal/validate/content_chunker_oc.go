package validate

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/hostfilesystem"

	"github.com/fxamacker/cbor/v2"
)

// The chunker check set, OC-1…OC-8: EXTENSION-CONTENT 3.9 §3.6.5's surfaces
// at the one configuration (§1.3), folded at arch 8b05434 from
// PROPOSAL-ONE-CHUNKER-FOR-ALL-CONTENT-SO-THE-SAME-BYTES-ARE-ONE-BLOB-
// WHOEVER-WROTE-THEM §4 (its §8 is the fold record; arch ROUTING-2026-12-09-h
// §3). They drive the PEER's producer over the
// wire: the validator writes each case's bytes through host/filesystem `write`
// (the one road on which a peer chunks bytes a client hands it) and reads the
// blob the write answers with (LOCAL-FILES §10.1: the blob rides `included`).
// §2.1's `sizes` puts each chunk's length in the blob, so the peer's
// boundaries are read off its own `sizes`.
//
// THE INPUTS. Every case names its generator and seed here, so a third
// implementation computes the same bytes without running this code:
//
//	sha256-ctr(seed, n): the first n bytes of
//	    SHA-256(S ‖ be64(0)) ‖ SHA-256(S ‖ be64(1)) ‖ SHA-256(S ‖ be64(2)) ‖ …
//	  where S is the UTF-8 bytes of the seed string (no terminator) and
//	  be64(i) is i as an 8-byte big-endian unsigned integer.
//	zeros(n): n bytes of 0x00.
//	insert(base, at, b): base with the single byte b inserted before
//	  base[at], so the result is n+1 bytes and base[at] moves to at+1.
//
// THE EXPECTED VALUES are pinned, not computed by this binary's chunker at
// run time: each case carries the chunk sizes §3.6.3 produces at the 1 MiB
// target (FastCDC/NC2, gear table §3.6.1) and the SHA-256 blob hash of the
// v3.9 blob. The row rebuilds the expected blob from the input and the pinned
// sizes with no chunker at all (each chunk is the slice the sizes name), so a
// peer is measured against the pins, and go's own chunker is held to the same
// pins by TestOCVectorsAreThisChunkersOutput. A peer at another home format
// is judged on its sizes and on the blob rebuilt under its own format; the
// SHA-256 pin applies where the peer wrote under SHA-256.

const (
	rowOC1 = "oc1_gear_table_first_16_entries"
	rowOC2 = "oc2_empty_content_is_a_blob_with_no_chunks"
	rowOC3 = "oc3_a_piece_at_or_below_min_size_is_never_split"
	rowOC4 = "oc4_boundaries_where_the_scan_crosses_from_mask_s_to_mask_l"
	rowOC5 = "oc5_zeros_are_cut_at_max_size_then_the_remainder"
	rowOC6 = "oc6_ten_mib_of_seeded_bytes_every_boundary"
	rowOC7 = "oc7_one_inserted_byte_changes_only_the_chunks_around_it"
	rowOC8 = "oc8_the_same_bytes_are_one_blob_through_every_road_of_one_peer"
	// rowOC8x is OC-8's two-peer half, run by the multi-peer suite.
	rowOC8x = "oc8_two_peers_write_the_same_bytes_as_one_blob_and_exchange_it"
)

// Each declaration is one literal (the conformance register reads a
// Declare's spec ref from source and cannot evaluate a concatenation).
const (
	ocDecl1  = "EXTENSION-CONTENT 3.9 §3.6.1 and §3.6.5 gear table surface (folded from PROPOSAL-ONE-CHUNKER-FOR-ALL-CONTENT-SO-THE-SAME-BYTES-ARE-ONE-BLOB-WHOEVER-WROTE-THEM, row OC-1): gear_table[i] = uint64_le(SHA-256(\"FastCDC\" || byte(i))[0:8]); the first 16 entries are pinned in ocGearFirst16. In-process: a peer publishes no gear table; OC-2..OC-7 measure the peer's table through its boundaries"
	ocDecl2  = "EXTENSION-CONTENT 3.9 §1.3, §2.1 and §3.6.5 empty content (folded from PROPOSAL-ONE-CHUNKER-FOR-ALL-CONTENT-SO-THE-SAME-BYTES-ARE-ONE-BLOB-WHOEVER-WROTE-THEM, row OC-2; sizes folded from PROPOSAL-THE-BLOB-CARRIES-ITS-CHUNK-SIZES-SO-A-READER-CAN-SEEK-AND-A-HANDLER-SERVES-ONLY-WHAT-THE-REQUEST-NAMES R1): input zeros(0), written through host/filesystem write. The peer's blob is total_size 0, chunking 1, chunk_size 1048576, chunks [], sizes []; SHA-256 blob hash pinned"
	ocDecl3  = "EXTENSION-CONTENT 3.9 §3.6.3 and §3.6.5 the min_size skip (folded from PROPOSAL-ONE-CHUNKER-FOR-ALL-CONTENT-SO-THE-SAME-BYTES-ARE-ONE-BLOB-WHOEVER-WROTE-THEM, row OC-3): inputs sha256-ctr(\"OC-3/a/14\", 262144) and sha256-ctr(\"OC-3/b/10\", 262145), each written through host/filesystem write. Each is ONE chunk: the last piece at or below min_size (262144) is never split. Sizes and SHA-256 blob hashes pinned"
	ocDecl4  = "EXTENSION-CONTENT 3.9 §3.6.3 and §3.6.5 the mask switch (folded from PROPOSAL-ONE-CHUNKER-FOR-ALL-CONTENT-SO-THE-SAME-BYTES-ARE-ONE-BLOB-WHOEVER-WROTE-THEM, row OC-4, its seeds and OC-4/d accepted at the fold, go R-T4): inputs sha256-ctr(\"OC-4/a/436876\", 1048575), sha256-ctr(\"OC-4/b/268103\", 1048576), sha256-ctr(\"OC-4/c/947419\", 1048577), sha256-ctr(\"OC-4/d/713332\", 1048578), each written through host/filesystem write. Each seed puts a mask_l-only fingerprint on a byte next to the mask switch: a, b, c are one chunk (that byte is still phase 1), d is [1048577, 1] (that byte is phase 2). Sizes and SHA-256 blob hashes pinned"
	ocDecl5  = "EXTENSION-CONTENT 3.9 §3.6.3 and §3.6.5 the forced cut (folded from PROPOSAL-ONE-CHUNKER-FOR-ALL-CONTENT-SO-THE-SAME-BYTES-ARE-ONE-BLOB-WHOEVER-WROTE-THEM, row OC-5): inputs zeros(2097152), zeros(2097153), zeros(5242880), each written through host/filesystem write. Every cut is forced at max_size (2097152), then the remainder: sizes [2097152], [2097152, 1], [2097152, 2097152, 1048576]; SHA-256 blob hashes pinned"
	ocDecl6  = "EXTENSION-CONTENT 3.9 §3.6.3 and §3.6.5 FastCDC boundary surface (folded from PROPOSAL-ONE-CHUNKER-FOR-ALL-CONTENT-SO-THE-SAME-BYTES-ARE-ONE-BLOB-WHOEVER-WROTE-THEM, row OC-6, interop-critical): input sha256-ctr(\"OC-6\", 10485760), written through host/filesystem write. Every boundary, byte offset by byte offset: the peer's sizes equal the pinned list, and its blob equals the pinned SHA-256 blob hash"
	ocDecl7  = "EXTENSION-CONTENT 3.9 §3.6.3 and §3.6.5 edit stability (folded from PROPOSAL-ONE-CHUNKER-FOR-ALL-CONTENT-SO-THE-SAME-BYTES-ARE-ONE-BLOB-WHOEVER-WROTE-THEM, row OC-7, interop-critical): input insert(sha256-ctr(\"OC-6\", 10485760), 4000000, 0x5A), written through host/filesystem write. Every boundary is pinned, and only the chunks around the insertion differ from OC-6's: the peer's own OC-6 and OC-7 blobs share every other chunk"
	ocDecl8  = "EXTENSION-CONTENT 3.9 §1.3 and §3.6.5 one blob across producers (folded from PROPOSAL-ONE-CHUNKER-FOR-ALL-CONTENT-SO-THE-SAME-BYTES-ARE-ONE-BLOB-WHOEVER-WROTE-THEM, row OC-8, one peer: two producing roads, go R-T2): input sha256-ctr(\"OC-8\", 3145735). Written through host/filesystem write at two paths and read back through host/filesystem read (the disk-index road), the peer answers ONE blob, equal to the pinned SHA-256 blob hash; its chunks, fetched through get-request (EXTENSION-CONTENT §4.2), are each the length sizes names (§2.1, §3.3) and reassemble to the input; a content-mode write carrying that blob lands the same bytes"
	ocDecl8x = "EXTENSION-CONTENT 3.9 §1.3 and §3.6.5 one blob across producers (folded from PROPOSAL-ONE-CHUNKER-FOR-ALL-CONTENT-SO-THE-SAME-BYTES-ARE-ONE-BLOB-WHOEVER-WROTE-THEM, row OC-8, two peers; the fold's exchange condition): input sha256-ctr(\"OC-8\", 3145735) written through host/filesystem write at peer A and at peer B gives one blob hash; A's blob and chunks, fetched through A's get-request, carried in a content-mode write to B, land the same bytes at B, and B's read answers the same blob"
)

// ocGearFirst16 is OC-1: gear_table[0..15] per §3.6.1, as 64-bit unsigned
// integers in hex.
var ocGearFirst16 = [16]uint64{
	0x0eb75f31aaad7868, 0x71410e2df6814b56, 0x34170b2c7cb60d4a, 0x9afbce467b41173c,
	0xcd83144e8db6cfe2, 0x28cf4868507db6fa, 0x883404c7b5d3ad7c, 0x08b39c177bd727db,
	0xa70d6831d632a901, 0xbac39eadce528ec5, 0xff877bd7ea6fbf8b, 0x4131f4fb0fe3ef5d,
	0xc3b479ec69cc7daf, 0x0ccc0eed773239b7, 0xd12bd920a20b3831, 0x2ad457fdc7a92baa,
}

// ocInput names one case's bytes.
type ocInput struct {
	gen  string // "sha256-ctr" or "zeros"
	seed string // sha256-ctr only
	n    int
	// insertAt / insertByte, when insert is set, insert one byte into the
	// generated bytes (OC-7).
	insert     bool
	insertAt   int
	insertByte byte
}

func (in ocInput) String() string {
	var s string
	switch in.gen {
	case "zeros":
		s = fmt.Sprintf("zeros(%d)", in.n)
	default:
		s = fmt.Sprintf("sha256-ctr(%q, %d)", in.seed, in.n)
	}
	if in.insert {
		s = fmt.Sprintf("insert(%s, %d, 0x%02X)", s, in.insertAt, in.insertByte)
	}
	return s
}

func (in ocInput) bytes() []byte {
	var b []byte
	switch in.gen {
	case "zeros":
		b = make([]byte, in.n)
	default:
		b = ocGenerate(in.seed, in.n)
	}
	if in.insert {
		out := make([]byte, 0, len(b)+1)
		out = append(out, b[:in.insertAt]...)
		out = append(out, in.insertByte)
		out = append(out, b[in.insertAt:]...)
		b = out
	}
	return b
}

// ocCase is one input and what §3.6.3 at the 1 MiB target makes of it.
type ocCase struct {
	id    string
	in    ocInput
	sizes []uint64
	blob  string // SHA-256 blob hash, 66-char hex (format byte + digest)
}

var ocOC6Input = ocInput{gen: "sha256-ctr", seed: "OC-6", n: 10485760}

// ocCases are the pinned vectors, by row.
var ocCases = map[string][]ocCase{
	rowOC2: {{id: "OC-2", in: ocInput{gen: "zeros", n: 0},
		sizes: []uint64{},
		blob:  "00be3c1af8f91cd4dfed3c44eb86d4f5247194090c81fa4dbce5febfe8897f431e"}},
	// Each OC-3 seed is the first whose bytes hold a mask_s hit before
	// min_size: an implementation that scanned from the chunk's start (no
	// min_size skip, no final-piece rule) would cut there.
	rowOC3: {
		{id: "OC-3/a", in: ocInput{gen: "sha256-ctr", seed: "OC-3/a/14", n: 262144},
			sizes: []uint64{262144},
			blob:  "00e70a8a1d138b6cf1f36ecbbb0f83b9dfbf611cd352014e2998a94fb12b23bd62"},
		{id: "OC-3/b", in: ocInput{gen: "sha256-ctr", seed: "OC-3/b/10", n: 262145},
			sizes: []uint64{262145},
			blob:  "00ce738a6501cd96b2c98acbc4d078c1de62dde92f837f99d7629b98048d6734fc"},
	},
	// Each OC-4 seed is the first "OC-4/x/k" whose fingerprint at one byte
	// next to the mask switch satisfies mask_l and not mask_s, with no earlier
	// phase-1 cut: a, b and c at byte 1048573, 1048574, 1048575 (still phase
	// 1, so a correct scan does NOT cut; switching early cuts one chunk
	// short), d at byte 1048576 (phase 2, so a correct scan cuts after it;
	// switching late does not).
	rowOC4: {
		{id: "OC-4/a", in: ocInput{gen: "sha256-ctr", seed: "OC-4/a/436876", n: 1048575},
			sizes: []uint64{1048575},
			blob:  "00eb8a930e9835b9d2a6059e94209659f1a744d3f3aec0e23dc3a2de1bfe2a2185"},
		{id: "OC-4/b", in: ocInput{gen: "sha256-ctr", seed: "OC-4/b/268103", n: 1048576},
			sizes: []uint64{1048576},
			blob:  "00cc1e4f76e30568d037edab0276337057b254232bb7f59c558ec16faa06420f29"},
		{id: "OC-4/c", in: ocInput{gen: "sha256-ctr", seed: "OC-4/c/947419", n: 1048577},
			sizes: []uint64{1048577},
			blob:  "0017c7aa1327965a57633dc7e1eae44267250639fd5b7a2e69dfea22bec10cae9e"},
		{id: "OC-4/d", in: ocInput{gen: "sha256-ctr", seed: "OC-4/d/713332", n: 1048578},
			sizes: []uint64{1048577, 1},
			blob:  "00c375008606a32f356e84e927154051c44512055af8d0b8023bc957c55a886e87"},
	},
	rowOC5: {
		{id: "OC-5/a", in: ocInput{gen: "zeros", n: 2097152},
			sizes: []uint64{2097152},
			blob:  "00904c6015f85386076399835adfbc15e894f0e181e79c1d4cab4f0ab2aa1c706b"},
		{id: "OC-5/b", in: ocInput{gen: "zeros", n: 2097153},
			sizes: []uint64{2097152, 1},
			blob:  "00b50a1889e381466c98a8368dc74fb8be7f1bb9f3e044358e04fa727f9f0a3992"},
		{id: "OC-5/c", in: ocInput{gen: "zeros", n: 5242880},
			sizes: []uint64{2097152, 2097152, 1048576},
			blob:  "003d304c1a082880d0d2afb0f335dfb6b75e133f0085d285e268aec16306f1a1a7"},
	},
	// OC-6 boundaries: 1060074, 3157226, 5254378, 6391590, 7704355, 8528664,
	// 10050204, 10485760. Phase-2 cuts, a phase-1 cut (824309), two forced
	// at max_size, and the final piece.
	rowOC6: {{id: "OC-6", in: ocOC6Input,
		sizes: []uint64{1060074, 2097152, 2097152, 1137212, 1312765, 824309, 1521540, 435556},
		blob:  "00650d79e668b7b54c13af124ff8fd96c2b9764bcf6f884b9443194c3fe630a07f"}},
	// OC-7 boundaries: 1060074, 3157226, 5254378, 6391591, 7704356, 8528665,
	// 10050205, 10485761. The byte lands in chunk 2, a forced max_size cut,
	// so chunk 3 changes too (its start moved); from 6391591 every boundary
	// is OC-6's plus one, and chunks 4..7 are OC-6's own.
	rowOC7: {{id: "OC-7", in: ocInput{gen: "sha256-ctr", seed: "OC-6", n: 10485760, insert: true, insertAt: 4000000, insertByte: 0x5A},
		sizes: []uint64{1060074, 2097152, 2097152, 1137213, 1312765, 824309, 1521540, 435556},
		blob:  "007743d84a7351774744920eeed008d4b8c74f8a612dae0bab06a1f3eb30dc9fa9"}},
	rowOC8: {{id: "OC-8", in: ocInput{gen: "sha256-ctr", seed: "OC-8", n: 3145735},
		sizes: []uint64{1297460, 1097464, 750811},
		blob:  "0089763705bb98a716fee3e3ea338f492ebd9fa7e0fe1801674c963ff5d02656d4"}},
}

// ocExpectedBlob rebuilds the blob the pinned sizes describe, with no
// chunker: chunk i is the slice of in that sizes[i] names, and every entity
// is authored under alg (the peer's format for its own blob; the floor for
// the pin). It returns the blob and its chunks in order.
func ocExpectedBlob(data []byte, sizes []uint64, alg byte) (entity.Entity, []entity.Entity, error) {
	var off uint64
	chunks := make([]entity.Entity, 0, len(sizes))
	hashes := make([]hash.Hash, 0, len(sizes))
	for _, s := range sizes {
		if off+s > uint64(len(data)) {
			return entity.Entity{}, nil, fmt.Errorf("%w: pinned sizes run past the %d-byte input", errOracleFixture, len(data))
		}
		raw, err := ecf.Encode(types.ContentChunkData{Payload: data[off : off+s]})
		if err != nil {
			return entity.Entity{}, nil, err
		}
		c, err := entity.NewEntityFormat(alg, types.TypeContentChunk, cbor.RawMessage(raw))
		if err != nil {
			return entity.Entity{}, nil, err
		}
		chunks = append(chunks, c)
		hashes = append(hashes, c.ContentHash)
		off += s
	}
	if off != uint64(len(data)) {
		return entity.Entity{}, nil, fmt.Errorf("%w: pinned sizes cover %d of %d bytes", errOracleFixture, off, len(data))
	}
	raw, err := ecf.Encode(types.ContentBlobData{
		TotalSize: uint64(len(data)),
		ChunkSize: types.DefaultChunkSize,
		Chunking:  types.ChunkingFastCDC,
		Chunks:    hashes,
		Sizes:     append([]uint64{}, sizes...),
	})
	if err != nil {
		return entity.Entity{}, nil, err
	}
	b, err := entity.NewEntityFormat(alg, types.TypeContentBlob, cbor.RawMessage(raw))
	return b, chunks, err
}

// ocBoundaries is the cumulative end offset of each chunk.
func ocBoundaries(sizes []uint64) []uint64 {
	out := make([]uint64, len(sizes))
	var off uint64
	for i, s := range sizes {
		off += s
		out[i] = off
	}
	return out
}

// ocWriteRaw writes data at path through host/filesystem write in bytes mode,
// the member written raw so a zero-length write is `bytes: h”` and never
// absent (WriteRequestData's omitempty drops an empty slice).
func ocWriteRaw(ctx context.Context, client *PeerClient, path string, data []byte) (types.ExecuteResponseData, entity.Envelope, error) {
	raw, err := ecf.Encode(map[string]interface{}{"bytes": data, "create_dirs": true})
	if err != nil {
		return types.ExecuteResponseData{}, entity.Envelope{}, err
	}
	params, err := entity.NewEntity(hostfilesystem.TypeWriteRequest, cbor.RawMessage(raw))
	if err != nil {
		return types.ExecuteResponseData{}, entity.Envelope{}, err
	}
	uri := fmt.Sprintf("entity://%s/host/filesystem", client.RemotePeerID())
	env, _, err := client.SendExecute(ctx, uri, "write", params, &types.ResourceTarget{Targets: []string{path}})
	if err != nil {
		return types.ExecuteResponseData{}, entity.Envelope{}, err
	}
	resp, err := types.ExecuteResponseDataFromEntity(env.Root)
	return resp, env, err
}

// ocPeerBlob is the blob a host/filesystem write or read answered with: the
// result's content hash and the blob entity from `included`.
func ocPeerBlob(resp types.ExecuteResponseData, env entity.Envelope) (hash.Hash, types.ContentBlobData, error) {
	if resp.Status != 200 {
		return hash.Hash{}, types.ContentBlobData{}, fmt.Errorf("status %d", resp.Status)
	}
	res, err := decodeResultEntity(resp.Result)
	if err != nil {
		return hash.Hash{}, types.ContentBlobData{}, fmt.Errorf("decode result: %w", err)
	}
	var fd hostfilesystem.FileData
	if err := ecf.Decode(res.Data, &fd); err != nil {
		return hash.Hash{}, types.ContentBlobData{}, fmt.Errorf("decode file result: %w", err)
	}
	be, ok := env.Included[fd.Content]
	if !ok {
		return fd.Content, types.ContentBlobData{}, fmt.Errorf("the blob %s is not in the response's included (LOCAL-FILES §10.1 MUST)", fd.Content)
	}
	if be.Type != types.TypeContentBlob {
		return fd.Content, types.ContentBlobData{}, fmt.Errorf("the included %s is a %q, not a blob", fd.Content, be.Type)
	}
	var b types.ContentBlobData
	if err := ecf.Decode(be.Data, &b); err != nil {
		return fd.Content, types.ContentBlobData{}, fmt.Errorf("decode blob: %w", err)
	}
	return fd.Content, b, nil
}

// ocJudge compares a peer's blob for data with the pinned case. It returns ""
// when the peer's blob is the pinned one.
func ocJudge(c ocCase, data []byte, got hash.Hash, b types.ContentBlobData) string {
	if b.Sizes == nil {
		return fmt.Sprintf("%s: the blob carries no sizes (CONTENT 3.9 §2.1: required; a blob without it is not a v3.9 blob)", c.id)
	}
	if b.Chunking != types.ChunkingFastCDC || b.ChunkSize != types.DefaultChunkSize {
		return fmt.Sprintf("%s: the blob declares chunking %d, chunk_size %d; every producer writes chunking 1 at 1048576 (OC1)", c.id, b.Chunking, b.ChunkSize)
	}
	if b.TotalSize != uint64(len(data)) {
		return fmt.Sprintf("%s: total_size %d for %d bytes", c.id, b.TotalSize, len(data))
	}
	if d := ocFirstBoundaryDiff(b.Sizes, c.sizes); d != "" {
		return fmt.Sprintf("%s: %s", c.id, d)
	}
	want, _, err := ocExpectedBlob(data, c.sizes, got.Algorithm)
	if err != nil {
		return fmt.Sprintf("%s: rebuild the expected blob: %v", c.id, err)
	}
	if got != want.ContentHash {
		return fmt.Sprintf("%s: the boundaries match but the blob hash %s is not the expected %s (chunk hashes, or the blob's encoding, differ)", c.id, got, want.ContentHash)
	}
	if got.Algorithm == hash.AlgorithmSHA256 && hex.EncodeToString(got.Bytes()) != c.blob {
		return fmt.Sprintf("%s: blob hash %s is not the pinned %s", c.id, hex.EncodeToString(got.Bytes()), c.blob)
	}
	return ""
}

// ocFirstBoundaryDiff names the first boundary at which got and want part.
func ocFirstBoundaryDiff(got, want []uint64) string {
	g, w := ocBoundaries(got), ocBoundaries(want)
	for i := 0; i < len(g) && i < len(w); i++ {
		if g[i] != w[i] {
			return fmt.Sprintf("boundary %d is at byte %d, pinned at %d (%d chunks, pinned %d)", i, g[i], w[i], len(g), len(w))
		}
	}
	if len(g) != len(w) {
		return fmt.Sprintf("%d chunks, pinned %d (boundaries agree up to the shorter list)", len(g), len(w))
	}
	return ""
}

func ocSizesString(sizes []uint64) string {
	parts := make([]string, len(sizes))
	for i, s := range sizes {
		parts[i] = fmt.Sprint(s)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

// ocGearFormula is §3.6.1 for one index, computed here rather than read from
// the chunker package: uint64_le(SHA-256("FastCDC" || byte(i))[0:8]).
func ocGearFormula(i byte) uint64 {
	s := sha256.Sum256(append([]byte("FastCDC"), i))
	return binary.LittleEndian.Uint64(s[:8])
}

// ocGeneratorKAT is sha256-ctr("OC-6", 40) in hex: the first block whole and
// 8 bytes of the second, so a reader can check its generator alone.
const ocGeneratorKAT = "76eb6fe7499b4abac536a1f85eb8030862838c23be06a4812533d9e2a1cd7de8509a029be158052c"

// declareContentChunkerSet declares OC-1…OC-8's one-peer rows.
func declareContentChunkerSet(r *CheckRunner) {
	r.Declare(rowOC1, ocDecl1)
	r.Declare(rowOC2, ocDecl2)
	r.Declare(rowOC3, ocDecl3)
	r.Declare(rowOC4, ocDecl4)
	r.Declare(rowOC5, ocDecl5)
	r.Declare(rowOC6, ocDecl6)
	r.Declare(rowOC7, ocDecl7)
	r.Declare(rowOC8, ocDecl8)
}

// ocNoRoot is why the set cannot reach a peer's producer. A skip counts as a
// failure: the rows did not run.
const ocNoRoot = "the peer advertises no writable host/filesystem root, the one road on which a peer chunks bytes a client hands it, so the chunker set cannot reach its producer (start the peer with a files root)"

// ocPath is where a case is written under base.
func ocPath(base, id, suffix string) string {
	return base + "validate-oc/" + strings.ReplaceAll(id, "/", "-") + suffix + ".bin"
}

// ocWriteAndJudge writes one case at path and judges the peer's blob. It
// returns the peer's blob hash and blob entity for rows that go on.
func ocWriteAndJudge(ctx context.Context, client *PeerClient, c ocCase, data []byte, path string) (hash.Hash, entity.Entity, types.ContentBlobData, string) {
	resp, env, err := ocWriteRaw(ctx, client, path, data)
	if err != nil {
		return hash.Hash{}, entity.Entity{}, types.ContentBlobData{}, fmt.Sprintf("%s: write %s: %v", c.id, c.in, err)
	}
	if resp.Status != 200 {
		return hash.Hash{}, entity.Entity{}, types.ContentBlobData{}, fmt.Sprintf("%s: write %s answered %d %s", c.id, c.in, resp.Status, errorCodeOf(resp))
	}
	got, b, err := ocPeerBlob(resp, env)
	if err != nil {
		return got, entity.Entity{}, b, fmt.Sprintf("%s: %v", c.id, err)
	}
	if msg := ocJudge(c, data, got, b); msg != "" {
		return got, env.Included[got], b, msg + " — input " + c.in.String()
	}
	return got, env.Included[got], b, ""
}

// runContentChunkerSet runs OC-1…OC-8's one-peer rows against the peer's
// host/filesystem producer.
func runContentChunkerSet(ctx context.Context, r *CheckRunner, client *PeerClient) {
	base, haveRoot := discoverWritableLocalFilesPrefix(ctx, client)
	var cleanup []string
	defer func() {
		for _, p := range cleanup {
			_, _, _ = localFilesExecuteSimple(ctx, client, "delete", p)
		}
	}()

	r.Run(rowOC1, func() CheckOutcome {
		for i, want := range ocGearFirst16 {
			if got := ocGearFormula(byte(i)); got != want {
				return FailCheck(fmt.Sprintf("§3.6.1's formula gives gear[%d] = 0x%016x, pinned 0x%016x", i, got, want))
			}
		}
		return PassCheck(fmt.Sprintf("gear[0..15] pinned and re-derived from SHA-256(\"FastCDC\" || i): gear[0] = 0x%016x … gear[15] = 0x%016x", ocGearFirst16[0], ocGearFirst16[15]))
	})

	peerOC6 := map[string]types.ContentBlobData{}
	for _, row := range []string{rowOC2, rowOC3, rowOC4, rowOC5, rowOC6, rowOC7} {
		row := row
		r.Run(row, func() CheckOutcome {
			if !haveRoot {
				return SkipCheck(ocNoRoot)
			}
			var done []string
			for _, c := range ocCases[row] {
				data := c.in.bytes()
				path := ocPath(base, c.id, "")
				cleanup = append(cleanup, path)
				_, _, b, msg := ocWriteAndJudge(ctx, client, c, data, path)
				if msg != "" {
					return FailCheck(msg)
				}
				peerOC6[c.id] = b
				done = append(done, fmt.Sprintf("%s %s", c.id, ocSizesString(c.sizes)))
			}
			if row == rowOC7 {
				if msg := ocEditStability(peerOC6["OC-6"], peerOC6["OC-7"]); msg != "" {
					return FailCheck(msg)
				}
				return PassCheck("the peer's blobs are the pinned ones: " + strings.Join(done, "; ") + "; its OC-6 and OC-7 blobs share every chunk but 2 and 3 (the byte is in chunk 2, a forced max_size cut, so chunk 3's start moved)")
			}
			return PassCheck("the peer's blobs are the pinned ones (sizes and blob hash): " + strings.Join(done, "; "))
		})
	}

	r.Run(rowOC8, func() CheckOutcome {
		if !haveRoot {
			return SkipCheck(ocNoRoot)
		}
		c := ocCases[rowOC8][0]
		data := c.in.bytes()
		pa, pb, pc := ocPath(base, c.id, "-write-a"), ocPath(base, c.id, "-write-b"), ocPath(base, c.id, "-content-mode")
		cleanup = append(cleanup, pa, pb, pc)
		h1, blobEnt, b, msg := ocWriteAndJudge(ctx, client, c, data, pa)
		if msg != "" {
			return FailCheck("write road: " + msg)
		}
		h2, _, _, msg := ocWriteAndJudge(ctx, client, c, data, pb)
		if msg != "" {
			return FailCheck("second path: " + msg)
		}
		if h2 != h1 {
			return FailCheck(fmt.Sprintf("the same bytes at two paths are two blobs: %s and %s", h1, h2))
		}
		// The read road: the handler chunks the file on disk itself.
		rr, renv, err := localFilesExecuteSimple(ctx, client, "read", pa)
		if err != nil {
			return FailCheck("read road: " + err.Error())
		}
		hr, _, err := ocPeerBlob(rr, renv)
		if err != nil {
			return FailCheck("read road: " + err.Error())
		}
		if hr != h1 {
			return FailCheck(fmt.Sprintf("the read road answers blob %s for the bytes the write road made %s", hr, h1))
		}
		// get-request (§4.2): every chunk, each the length sizes names.
		chunks, msg := ocFetchChunks(ctx, client, pa, h1, b)
		if msg != "" {
			return FailCheck("get-request: " + msg)
		}
		if msg := ocReassembles(b, chunks, data); msg != "" {
			return FailCheck("get-request: " + msg)
		}
		// A content-mode write carrying that blob lands the same bytes.
		carried := map[hash.Hash]entity.Entity{h1: blobEnt}
		for h, e := range chunks {
			carried[h] = e
		}
		wr, wenv, err := localFilesExecuteWriteCarrying(ctx, client, nil, &h1, true, pc, carried)
		if err != nil {
			return FailCheck("content-mode write: " + err.Error())
		}
		if wr.Status != 200 {
			return FailCheck(fmt.Sprintf("content-mode write of the peer's own blob answered %d %s", wr.Status, errorCodeOf(wr)))
		}
		if hw, _, err := ocPeerBlob(wr, wenv); err != nil || hw != h1 {
			return FailCheck(fmt.Sprintf("content-mode write answered blob %s (%v), want %s", hw, err, h1))
		}
		rr, renv, err = localFilesExecuteSimple(ctx, client, "read", pc)
		if err != nil {
			return FailCheck("read after the content-mode write: " + err.Error())
		}
		if hc, _, err := ocPeerBlob(rr, renv); err != nil || hc != h1 {
			return FailCheck(fmt.Sprintf("the file the content-mode write landed reads back as blob %s (%v), want %s", hc, err, h1))
		}
		return PassCheck(fmt.Sprintf("one blob %s %s through the write road at two paths, the read road, get-request (each chunk its sizes[i]) and a content-mode write", h1, ocSizesString(c.sizes)))
	})
}

// ocEditStability is OC-7's claim on the peer's own blobs: OC-7 differs from
// OC-6 in chunks 2 and 3 only (see the case's comment).
func ocEditStability(oc6, oc7 types.ContentBlobData) string {
	if len(oc6.Chunks) != 8 || len(oc7.Chunks) != 8 {
		return fmt.Sprintf("OC-6 has %d chunks and OC-7 %d at the peer; both are pinned at 8", len(oc6.Chunks), len(oc7.Chunks))
	}
	for i := range oc6.Chunks {
		same := oc6.Chunks[i] == oc7.Chunks[i]
		if moved := i == 2 || i == 3; moved == same {
			return fmt.Sprintf("chunk %d: shared with OC-6 = %v, want %v (only chunks 2 and 3 move)", i, same, !moved)
		}
	}
	return ""
}

// ocFetchChunks asks host/filesystem get-request at path for every chunk of
// blob, re-asking for `deferred` until the set is whole, and checks each
// chunk's length against sizes (CONTENT 3.9 §3.3: a reader checks every chunk it receives).
func ocFetchChunks(ctx context.Context, client *PeerClient, path string, blob hash.Hash, b types.ContentBlobData) (map[hash.Hash]entity.Entity, string) {
	out := map[hash.Hash]entity.Entity{}
	pending := append([]hash.Hash{}, b.Chunks...)
	for round := 0; len(pending) > 0; round++ {
		if round > len(b.Chunks) {
			return nil, "re-asking for deferred chunks did not finish"
		}
		resp, env, err := lfGetRequest(ctx, client, path, blob, pending)
		if err != nil {
			return nil, err.Error()
		}
		if resp.Status != 200 {
			return nil, fmt.Sprintf("answered %d %s", resp.Status, errorCodeOf(resp))
		}
		res, err := decodeResultEntity(resp.Result)
		if err != nil {
			return nil, "decode result: " + err.Error()
		}
		cr, err := types.ContentGetResponseDataFromEntity(res)
		if err != nil {
			return nil, "decode content-response: " + err.Error()
		}
		if len(cr.Missing) > 0 {
			return nil, fmt.Sprintf("%d chunks of the peer's own blob are missing", len(cr.Missing))
		}
		if len(cr.Found) == 0 {
			return nil, "no progress: nothing found"
		}
		for _, h := range cr.Found {
			e, ok := env.Included[h]
			if !ok {
				return nil, fmt.Sprintf("found chunk %s is not in included", h)
			}
			out[h] = e
		}
		pending = cr.Deferred
	}
	return out, ""
}

// ocReassembles checks every chunk against sizes[i] and that the chunks, in
// the blob's order, are data.
func ocReassembles(b types.ContentBlobData, chunks map[hash.Hash]entity.Entity, data []byte) string {
	var got []byte
	for i, h := range b.Chunks {
		e, ok := chunks[h]
		if !ok {
			return fmt.Sprintf("chunk %d not received", i)
		}
		var cd types.ContentChunkData
		if err := ecf.Decode(e.Data, &cd); err != nil {
			return fmt.Sprintf("chunk %d: %v", i, err)
		}
		if i >= len(b.Sizes) || uint64(len(cd.Payload)) != b.Sizes[i] {
			return fmt.Sprintf("chunk %d holds %d bytes; the blob's sizes say otherwise (CONTENT 3.9 §3.3)", i, len(cd.Payload))
		}
		got = append(got, cd.Payload...)
	}
	if string(got) != string(data) {
		return fmt.Sprintf("the chunks reassemble to %d bytes that are not the %d written", len(got), len(data))
	}
	return ""
}

// lfGetRequest sends host/filesystem get-request at path for hashes of blob.
func lfGetRequest(ctx context.Context, client *PeerClient, path string, blob hash.Hash, hashes []hash.Hash) (types.ExecuteResponseData, entity.Envelope, error) {
	params, err := hostfilesystem.GetRequestData{BlobHash: blob, Hashes: hashes}.ToEntity()
	if err != nil {
		return types.ExecuteResponseData{}, entity.Envelope{}, err
	}
	uri := fmt.Sprintf("entity://%s/host/filesystem", client.RemotePeerID())
	env, _, err := client.SendExecute(ctx, uri, "get-request", params, &types.ResourceTarget{Targets: []string{path}})
	if err != nil {
		return types.ExecuteResponseData{}, entity.Envelope{}, err
	}
	resp, err := types.ExecuteResponseDataFromEntity(env.Root)
	return resp, env, err
}

// runContentExchange is OC-8's two-peer half, run by the multi-peer suite:
// A and B are the first two peers. It is the fold's exchange condition
// (the one-chunker proposal's Amendment 1, met at the fold: CONTENT 3.9
// §3.6.5 "one blob across producers"): two code bases write one blob for the
// same bytes, and a blob in the v3.9 shape crosses from one to the other.
func runContentExchange(ctx context.Context, clients []*PeerClient) []CheckResult {
	r := NewCheckRunner(catContent)
	r.Declare(rowOC8x, ocDecl8x)
	r.Run(rowOC8x, func() CheckOutcome {
		if len(clients) < 2 {
			return SkipCheck("needs two peers")
		}
		a, b := clients[0], clients[1]
		baseA, okA := discoverWritableLocalFilesPrefix(ctx, a)
		baseB, okB := discoverWritableLocalFilesPrefix(ctx, b)
		if !okA || !okB {
			return SkipCheck(fmt.Sprintf("peer A writable host/filesystem root: %v, peer B: %v — %s", okA, okB, ocNoRoot))
		}
		c := ocCases[rowOC8][0]
		data := c.in.bytes()
		pa, pb, pbx := ocPath(baseA, c.id, "-peer-a"), ocPath(baseB, c.id, "-peer-b"), ocPath(baseB, c.id, "-from-a")
		defer func() {
			_, _, _ = localFilesExecuteSimple(ctx, a, "delete", pa)
			_, _, _ = localFilesExecuteSimple(ctx, b, "delete", pb)
			_, _, _ = localFilesExecuteSimple(ctx, b, "delete", pbx)
		}()
		hA, blobEntA, bA, msg := ocWriteAndJudge(ctx, a, c, data, pa)
		if msg != "" {
			return FailCheck("peer A: " + msg)
		}
		hB, _, _, msg := ocWriteAndJudge(ctx, b, c, data, pb)
		if msg != "" {
			return FailCheck("peer B: " + msg)
		}
		if hA != hB {
			return FailCheck(fmt.Sprintf("the same bytes are two blobs: A %s, B %s", hA, hB))
		}
		chunks, msg := ocFetchChunks(ctx, a, pa, hA, bA)
		if msg != "" {
			return FailCheck("A's get-request: " + msg)
		}
		if msg := ocReassembles(bA, chunks, data); msg != "" {
			return FailCheck("A's chunks: " + msg)
		}
		carried := map[hash.Hash]entity.Entity{hA: blobEntA}
		for h, e := range chunks {
			carried[h] = e
		}
		wr, wenv, err := localFilesExecuteWriteCarrying(ctx, b, nil, &hA, true, pbx, carried)
		if err != nil {
			return FailCheck("B's content-mode write of A's blob: " + err.Error())
		}
		if wr.Status != 200 {
			return FailCheck(fmt.Sprintf("B's content-mode write of A's blob answered %d %s", wr.Status, errorCodeOf(wr)))
		}
		if hw, _, err := ocPeerBlob(wr, wenv); err != nil || hw != hA {
			return FailCheck(fmt.Sprintf("B's content-mode write answered blob %s (%v), want A's %s", hw, err, hA))
		}
		rr, renv, err := localFilesExecuteSimple(ctx, b, "read", pbx)
		if err != nil {
			return FailCheck("B's read of the file A's blob landed: " + err.Error())
		}
		if hr, _, err := ocPeerBlob(rr, renv); err != nil || hr != hA {
			return FailCheck(fmt.Sprintf("B reads the file A's blob landed as blob %s (%v), want %s", hr, err, hA))
		}
		return PassCheck(fmt.Sprintf("A and B write one blob %s %s for the same bytes; A's blob and chunks, carried to B, land the same bytes and B reads them back as the same blob", hA, ocSizesString(c.sizes)))
	})
	return r.Results()
}
