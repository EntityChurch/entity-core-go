package validate

import (
	"bytes"
	"context"
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/content"
	"go.entitychurch.org/entity-core-go/ext/content/chunker"
	"go.entitychurch.org/entity-core-go/ext/hostfilesystem"
)

// The local-files rows CS-3, CS-4 and CS-6: DOMAIN-LOCAL-FILES 1.6 §5.3 and
// §5.5 with EXTENSION-CONTENT 3.9 §3.3's *differs* rule, folded at arch
// 8b05434 from
// PROPOSAL-A-CHUNK-SIZE-IS-THE-SENDER-S-CLAIM-A-CHUNKER-REFUSES-WHAT-IT-CANNOT-COMPUTE-AND-A-RECOMPUTE-THAT-CANNOT-RUN-ANSWERS-DIFFERS
// (§4 rows; its §6 is the fold record). Each drives the reverse write: a tree put of a file entry (app/file-bundle/file) at a
// mapped path, its blob and chunk carried in the request, is a remote write
// the handler takes to disk. The disk is read back over the wire with the
// handler's own `read`, which reads the file, so no row needs the peer's disk.
const (
	rowCS3 = "remote_write_declaring_chunk_size_zero_lands"
	rowCS4 = "remote_write_of_the_file_s_bytes_at_chunk_size_zero_leaves_them"
	rowCS6 = "remote_write_of_equal_bytes_under_fixed_chunking_is_skipped"
)

// Each declaration is one literal, not a shared prefix + "...": the conformance
// register reads a Declare's spec ref from source and cannot evaluate a
// concatenation, so a built string files the row as DYNAMIC (pass 0b).
const (
	lfCS3Declaration = "DOMAIN-LOCAL-FILES 1.6 §5.3 and §5.5 (folded from PROPOSAL-A-CHUNK-SIZE-IS-THE-SENDER-S-CLAIM-A-CHUNKER-REFUSES-WHAT-IT-CANNOT-COMPUTE-AND-A-RECOMPUTE-THAT-CANNOT-RUN-ANSWERS-DIFFERS C3, row CS-3): a file holds B; a remote write binds a blob of different bytes B′ declaring chunk_size 0. The file holds B′: a recompute that cannot run answers differs, and the write is never dropped"
	lfCS4Declaration = "DOMAIN-LOCAL-FILES 1.6 §5.3 and §5.5 (folded from PROPOSAL-A-CHUNK-SIZE-IS-THE-SENDER-S-CLAIM-A-CHUNKER-REFUSES-WHAT-IT-CANNOT-COMPUTE-AND-A-RECOMPUTE-THAT-CANNOT-RUN-ANSWERS-DIFFERS, row CS-4, control for CS-3): as CS-3, with the blob of B itself at chunk_size 0. The file holds B, whether the handler writes or skips"
	lfCS6Declaration = "DOMAIN-LOCAL-FILES 1.6 §5.3 and §5.5 (folded from PROPOSAL-A-CHUNK-SIZE-IS-THE-SENDER-S-CLAIM-A-CHUNKER-REFUSES-WHAT-IT-CANNOT-COMPUTE-AND-A-RECOMPUTE-THAT-CANNOT-RUN-ANSWERS-DIFFERS C4, row CS-6): a file holds B; a remote write binds a blob of B under chunking 0 (fixed) at a valid chunk_size. It is skipped: the recompute uses the blob's chunking, so the file is not rewritten (its modified_at does not move)"
)

// csDeadline bounds how long a row waits for a reverse write to land. The
// write is event-driven, so it is awaited, never assumed.
const csDeadline = 10 * time.Second

// csRemoteWrite binds a file entry (app/file-bundle/file) for data at path with one chunk,
// recording chunking and chunkSize in the blob as given. A chunk_size of 0
// is the sender's claim, which a receiver must survive (CONTENT 3.9 §3.3).
func csRemoteWrite(ctx context.Context, client *PeerClient, path string, data []byte, chunking, chunkSize uint64) error {
	blob, chunks, err := content.BuildBlob(data, []chunker.ChunkRange{{Start: 0, End: uint64(len(data))}}, chunking, chunkSize)
	if err != nil {
		return fmt.Errorf("build blob: %w", err)
	}
	carried := map[hash.Hash]entity.Entity{blob.ContentHash: blob}
	for _, c := range chunks {
		carried[c.ContentHash] = c
	}
	rec, err := hostfilesystem.BundleFileData{Content: blob.ContentHash}.ToEntity()
	if err != nil {
		return fmt.Errorf("build record: %w", err)
	}
	params, resource, err := tree.CreatePutRequest(path, &rec)
	if err != nil {
		return fmt.Errorf("create put request: %w", err)
	}
	uri := fmt.Sprintf("entity://%s/system/tree", client.RemotePeerID())
	env, _, err := client.SendExecuteWithIncluded(ctx, uri, "put", params, resource, carried)
	if err != nil {
		return err
	}
	resp, err := types.ExecuteResponseDataFromEntity(env.Root)
	if err != nil {
		return fmt.Errorf("decode put response: %w", err)
	}
	if resp.Status != 200 {
		return fmt.Errorf("tree put status %d", resp.Status)
	}
	return nil
}

// csDiskFile reads path through the handler and returns the bytes on disk and
// their modified_at. A small file's blob and chunks are inline-included
// (§10.1 MUST), so the bytes are reassembled from the response.
func csDiskFile(ctx context.Context, client *PeerClient, path string) ([]byte, uint64, error) {
	resp, env, err := localFilesExecuteSimple(ctx, client, "read", path)
	if err != nil {
		return nil, 0, err
	}
	if resp.Status != 200 {
		return nil, 0, fmt.Errorf("read status %d", resp.Status)
	}
	ent, err := decodeResultEntity(resp.Result)
	if err != nil {
		return nil, 0, err
	}
	var fd hostfilesystem.FileData
	if err := ecf.Decode(ent.Data, &fd); err != nil {
		return nil, 0, fmt.Errorf("decode read result: %w", err)
	}
	blob, err := decodeBlob(env.Included[fd.Content])
	if err != nil {
		return nil, 0, fmt.Errorf("the read's blob is not included: %w", err)
	}
	var out []byte
	for _, ch := range blob.Chunks {
		var cd types.ContentChunkData
		if err := ecf.Decode(env.Included[ch].Data, &cd); err != nil {
			return nil, 0, fmt.Errorf("the read's chunk %s is not included: %w", ch, err)
		}
		out = append(out, cd.Payload...)
	}
	var mt uint64
	if fd.ModifiedAt != nil {
		mt = *fd.ModifiedAt
	}
	return out, mt, nil
}

// csAwaitBytes polls the disk until it holds want or the deadline passes, and
// returns how long it took.
func csAwaitBytes(ctx context.Context, client *PeerClient, path string, want []byte) (time.Duration, []byte, error) {
	start := time.Now()
	var got []byte
	var err error
	for time.Since(start) < csDeadline {
		got, _, err = csDiskFile(ctx, client, path)
		if err == nil && bytes.Equal(got, want) {
			return time.Since(start), got, nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return time.Since(start), got, err
}

// csSetup writes body at path over local files, as the file the row starts from.
func csSetup(ctx context.Context, client *PeerClient, path string, body []byte) error {
	resp, _, err := localFilesExecuteWrite(ctx, client, body, nil, false, path)
	if err != nil {
		return err
	}
	if resp.Status != 200 {
		return fmt.Errorf("write status %d", resp.Status)
	}
	return nil
}

func runLocalFilesChunkSize(ctx context.Context, r *CheckRunner, client *PeerClient, base string) {
	var landed time.Duration
	cleanup := []string{}
	defer func() {
		for _, p := range cleanup {
			_, _, _ = localFilesExecuteSimple(ctx, client, "delete", p)
		}
	}()

	r.Run(rowCS3, func() CheckOutcome {
		path := base + "validate-cs3.txt"
		b := []byte("CS-3: the file's bytes before the remote write")
		bPrime := []byte("CS-3: the remote write's different bytes, declared at chunk_size 0")
		if err := csSetup(ctx, client, path, b); err != nil {
			return FailCheck("setup: write B: " + err.Error())
		}
		cleanup = append(cleanup, path)
		if err := csRemoteWrite(ctx, client, path, bPrime, types.ChunkingFastCDC, 0); err != nil {
			return FailCheck("the remote write (tree put of a file entry, blob at chunk_size 0): " + err.Error())
		}
		took, got, err := csAwaitBytes(ctx, client, path, bPrime)
		if !bytes.Equal(got, bPrime) {
			if bytes.Equal(got, b) {
				return FailCheck(fmt.Sprintf("after %s the file still holds B: the write of B′ at chunk_size 0 was dropped", took.Round(time.Millisecond)))
			}
			return FailCheck(fmt.Sprintf("after %s the file holds neither B nor B′ (%d bytes, read error: %v)", took.Round(time.Millisecond), len(got), err))
		}
		landed = took
		return PassCheck(fmt.Sprintf("the file holds B′ after %s", took.Round(time.Millisecond)))
	})

	r.Run(rowCS4, func() CheckOutcome {
		// Vacuous unless a reverse write is seen to land: a handler that
		// never writes would leave B too.
		if out, ok := r.Require(rowCS3); !ok {
			return out
		}
		path := base + "validate-cs4.txt"
		b := []byte("CS-4: the file's bytes, and the remote write's, at chunk_size 0")
		if err := csSetup(ctx, client, path, b); err != nil {
			return FailCheck("setup: write B: " + err.Error())
		}
		cleanup = append(cleanup, path)
		if err := csRemoteWrite(ctx, client, path, b, types.ChunkingFastCDC, 0); err != nil {
			return FailCheck("the remote write of B at chunk_size 0: " + err.Error())
		}
		time.Sleep(csSettle(landed))
		got, _, err := csDiskFile(ctx, client, path)
		if err != nil {
			return FailCheck("read after the settle: " + err.Error())
		}
		if !bytes.Equal(got, b) {
			return FailCheck(fmt.Sprintf("the file no longer holds B (%d bytes)", len(got)))
		}
		return PassCheck("the file holds B")
	})

	r.Run(rowCS6, func() CheckOutcome {
		// A skip leaves nothing to see, so the row counts only once a
		// reverse write has been seen to land inside the settle it waits.
		if out, ok := r.Require(rowCS3); !ok {
			return out
		}
		path := base + "validate-cs6.txt"
		b := []byte("CS-6: the file's bytes, and the remote write's, under fixed chunking")
		if err := csSetup(ctx, client, path, b); err != nil {
			return FailCheck("setup: write B: " + err.Error())
		}
		cleanup = append(cleanup, path)
		_, before, err := csDiskFile(ctx, client, path)
		if err != nil {
			return FailCheck("read before the remote write: " + err.Error())
		}
		if before == 0 {
			return FailCheck("the read carries no modified_at, so a rewrite cannot be told from a skip")
		}
		// A whole second, so a rewrite is stamped with a different time on a
		// disk with coarse mtimes.
		time.Sleep(1100 * time.Millisecond)
		if err := csRemoteWrite(ctx, client, path, b, types.ChunkingFixed, types.DefaultChunkSize); err != nil {
			return FailCheck("the remote write of B under fixed chunking: " + err.Error())
		}
		time.Sleep(csSettle(landed))
		got, after, err := csDiskFile(ctx, client, path)
		if err != nil {
			return FailCheck("read after the settle: " + err.Error())
		}
		if !bytes.Equal(got, b) {
			return FailCheck(fmt.Sprintf("the file no longer holds B (%d bytes)", len(got)))
		}
		if after != before {
			return FailCheck(fmt.Sprintf("the file was rewritten (modified_at %d → %d): the recompute did not chunk at the blob's chunking", before, after))
		}
		return PassCheck("the write was skipped: the file holds B and its modified_at did not move")
	})
}

// csSettle is how long a row that expects nothing to change waits: three
// times what CS-3's write took to land, and never under two seconds.
func csSettle(landed time.Duration) time.Duration {
	if s := 3 * landed; s > 2*time.Second {
		return s
	}
	return 2 * time.Second
}
