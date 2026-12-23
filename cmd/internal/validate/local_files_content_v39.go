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
	"go.entitychurch.org/entity-core-go/ext/hostfilesystem"

	"github.com/fxamacker/cbor/v2"
)

// EXTENSION-CONTENT 3.9 (folded at arch 8b05434) at the file bridge, over
// the wire:
//
//   - CT-SIZES (§2.1 Well-formed, §3.3; folded from
//     PROPOSAL-THE-BLOB-CARRIES-ITS-CHUNK-SIZES-… R1): a blob with a missing
//     size, a wrong sum, no sizes at all, or a chunk of another length than
//     its size is refused for reassembly with 400 invalid_params, and nothing
//     is kept (§2.1; ruled at the fold, go R-T1). The file bridge's
//     content-mode write is the reader that reassembles a blob a client hands
//     it.
//   - CT-SCOPE (§4.4 step 1; folded from the same proposal's R2): get-request
//     at resource A naming a blob only resource B references serves none of
//     it, including after the caller binds, at A, a record that names B's
//     blob.
//   - CS-5 (§3.3, a blob's `chunking` and `chunk_size` are its author's claim;
//     folded from PROPOSAL-A-CHUNK-SIZE-IS-THE-SENDER-S-CLAIM-… C2): a blob
//     that declares chunk_size 0 is accepted and reassembled; reassembly does
//     not read the declared pair.
const (
	rowCTSizes = "content_mode_write_refuses_a_malformed_blob"
	rowCTScope = "get_request_serves_only_what_the_resource_references"
	rowCS5     = "content_mode_write_of_a_blob_declaring_chunk_size_zero_reassembles"
)

const (
	lfCTSizesDeclaration = "EXTENSION-CONTENT 3.9 §2.1 Well-formed and §3.3 (folded from PROPOSAL-THE-BLOB-CARRIES-ITS-CHUNK-SIZES-SO-A-READER-CAN-SEEK-AND-A-HANDLER-SERVES-ONLY-WHAT-THE-REQUEST-NAMES R1, row CT-SIZES; the code ruled at the fold, go R-T1): a content-mode host/filesystem write carrying a blob with no sizes, a size missing, a wrong sum, or a chunk whose length is not its size answers 400 invalid_params and lands no file; control: the same chunks under a well-formed blob land"
	lfCTScopeDeclaration = "EXTENSION-CONTENT 3.9 §4.4 step 1 (folded from PROPOSAL-THE-BLOB-CARRIES-ITS-CHUNK-SIZES-SO-A-READER-CAN-SEEK-AND-A-HANDLER-SERVES-ONLY-WHAT-THE-REQUEST-NAMES R2, row CT-SCOPE): host/filesystem get-request at resource A naming a blob only resource B references serves none of B's chunks, and still none after the caller binds at A a file entry (app/file-bundle/file) naming B's blob; control: the same request at B is served"
	lfCS5Declaration     = "EXTENSION-CONTENT 3.9 §3.3 (folded from PROPOSAL-A-CHUNK-SIZE-IS-THE-SENDER-S-CLAIM-A-CHUNKER-REFUSES-WHAT-IT-CANNOT-COMPUTE-AND-A-RECOMPUTE-THAT-CANNOT-RUN-ANSWERS-DIFFERS C2, row CS-5): a blob declaring chunking 1 at chunk_size 0, well-formed, carried in a content-mode host/filesystem write, is accepted and reassembled (200, the file holds its bytes): reassembly does not read the declared pair"
)

func declareLocalFilesContentV39(r *CheckRunner) {
	r.Declare(rowCTSizes, lfCTSizesDeclaration)
	r.Declare(rowCTScope, lfCTScopeDeclaration)
	r.Declare(rowCS5, lfCS5Declaration)
}

// v39Floor authors an entity at the ECFv1-SHA-256 floor.
func v39Floor(typ string, v interface{}) (entity.Entity, error) {
	raw, err := ecf.Encode(v)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntityFormat(hash.AlgorithmSHA256, typ, cbor.RawMessage(raw))
}

// v39Chunks authors one chunk per payload at the floor.
func v39Chunks(payloads ...string) ([]entity.Entity, []hash.Hash, error) {
	var es []entity.Entity
	var hs []hash.Hash
	for _, p := range payloads {
		e, err := v39Floor(types.TypeContentChunk, types.ContentChunkData{Payload: []byte(p)})
		if err != nil {
			return nil, nil, err
		}
		es = append(es, e)
		hs = append(hs, e.ContentHash)
	}
	return es, hs, nil
}

// v39ContentWrite writes blob at path in content mode, carrying it and chunks.
func v39ContentWrite(ctx context.Context, client *PeerClient, path string, blob entity.Entity, chunks []entity.Entity) (types.ExecuteResponseData, error) {
	carried := map[hash.Hash]entity.Entity{blob.ContentHash: blob}
	for _, c := range chunks {
		carried[c.ContentHash] = c
	}
	h := blob.ContentHash
	resp, _, err := localFilesExecuteWriteCarrying(ctx, client, nil, &h, true, path, carried)
	return resp, err
}

// v39FileAbsent reports whether a read of path finds no file.
func v39FileAbsent(ctx context.Context, client *PeerClient, path string) (bool, string) {
	resp, _, err := localFilesExecuteSimple(ctx, client, "read", path)
	if err != nil {
		return false, err.Error()
	}
	return resp.Status == 404, fmt.Sprintf("%d %s", resp.Status, errorCodeOf(resp))
}

func runLocalFilesContentV39(ctx context.Context, r *CheckRunner, client *PeerClient, base string) {
	var cleanup []string
	defer func() {
		for _, p := range cleanup {
			_, _, _ = localFilesExecuteSimple(ctx, client, "delete", p)
		}
	}()

	r.Run(rowCTSizes, func() CheckOutcome {
		chunks, hs, err := v39Chunks("CT-SIZES: the first chunk, 34 b", "and a second")
		if err != nil {
			return FailCheck("build chunks: " + err.Error())
		}
		l0, l1 := uint64(len("CT-SIZES: the first chunk, 34 b")), uint64(len("and a second"))
		blobOf := func(members map[string]interface{}) (entity.Entity, error) {
			m := map[string]interface{}{"total_size": l0 + l1, "chunk_size": types.DefaultChunkSize, "chunking": types.ChunkingFastCDC, "chunks": hs}
			for k, v := range members {
				if v == nil {
					delete(m, k)
				} else {
					m[k] = v
				}
			}
			return v39Floor(types.TypeContentBlob, m)
		}
		cases := []struct {
			name    string
			members map[string]interface{}
		}{
			{"no sizes", map[string]interface{}{"sizes": nil}},
			{"a size missing", map[string]interface{}{"sizes": []uint64{l0 + l1}}},
			{"a wrong sum", map[string]interface{}{"sizes": []uint64{l0, l1 + 1}, "total_size": l0 + l1}},
			{"a size of zero", map[string]interface{}{"sizes": []uint64{l0 + l1, 0}}},
			{"a chunk of another length (the sum is right)", map[string]interface{}{"sizes": []uint64{l1, l0}}},
		}
		var seen []string
		for i, c := range cases {
			blob, err := blobOf(c.members)
			if err != nil {
				return FailCheck(c.name + ": build blob: " + err.Error())
			}
			path := fmt.Sprintf("%svalidate-ct-sizes-%d.txt", base, i)
			cleanup = append(cleanup, path)
			resp, err := v39ContentWrite(ctx, client, path, blob, chunks)
			if err != nil {
				return FailCheck(c.name + ": " + err.Error())
			}
			if resp.Status == 200 {
				return FailCheck(fmt.Sprintf("%s: the content-mode write answered 200 — a malformed blob was reassembled (CONTENT 3.9 §2.1)", c.name))
			}
			// Nothing is kept, whatever the code: judged before the code, so
			// a wrong code on a write that also landed reports the landing.
			if absent, got := v39FileAbsent(ctx, client, path); !absent {
				return FailCheck(fmt.Sprintf("%s: the write answered %d %s, and a read of the path answers %s: a file landed", c.name, resp.Status, errorCodeOf(resp), got))
			}
			// CONTENT 3.9 §2.1, ruled at the fold (go R-T1): a malformed
			// blob, or a chunk whose length is not its sizes[i], at an
			// operation that reassembles it answers 400 invalid_params.
			if resp.Status != 400 || errorCodeOf(resp) != "invalid_params" {
				return FailCheck(fmt.Sprintf("%s: refused with %d %s and no file landed; CONTENT 3.9 §2.1 answers 400 invalid_params", c.name, resp.Status, errorCodeOf(resp)))
			}
			seen = append(seen, fmt.Sprintf("%s → 400 invalid_params", c.name))
		}
		good, err := blobOf(map[string]interface{}{"sizes": []uint64{l0, l1}})
		if err != nil {
			return FailCheck("control: build blob: " + err.Error())
		}
		path := base + "validate-ct-sizes-control.txt"
		cleanup = append(cleanup, path)
		resp, err := v39ContentWrite(ctx, client, path, good, chunks)
		if err != nil || resp.Status != 200 {
			return FailCheck(fmt.Sprintf("control: the well-formed blob of the same chunks answered %d %s (%v): the refusals above say nothing", resp.Status, errorCodeOf(resp), err))
		}
		return PassCheck("refused, no file landed: " + joinSemi(seen) + "; control: the well-formed blob lands 200")
	})

	r.Run(rowCTScope, func() CheckOutcome {
		pa, pb := base+"validate-ct-scope-a.txt", base+"validate-ct-scope-b.txt"
		bodyA := []byte("CT-SCOPE: the bytes at resource A")
		bodyB := []byte("CT-SCOPE: resource B's bytes, which a caller at A is not served")
		cleanup = append(cleanup, pa, pb)
		if err := csSetup(ctx, client, pa, bodyA); err != nil {
			return FailCheck("setup: write A: " + err.Error())
		}
		respB, envB, err := localFilesExecuteWrite(ctx, client, bodyB, nil, true, pb)
		if err != nil || respB.Status != 200 {
			return FailCheck(fmt.Sprintf("setup: write B: %d %v", respB.Status, err))
		}
		hB, blobB, err := ocPeerBlob(respB, envB)
		if err != nil {
			return FailCheck("setup: B's blob: " + err.Error())
		}
		servesB := func(path string) (bool, string, error) {
			resp, env, err := lfGetRequest(ctx, client, path, hB, blobB.Chunks)
			if err != nil {
				return false, "", err
			}
			for _, c := range blobB.Chunks {
				if _, ok := env.Included[c]; ok {
					return true, fmt.Sprintf("%d", resp.Status), nil
				}
			}
			return false, fmt.Sprintf("%d %s", resp.Status, errorCodeOf(resp)), nil
		}
		if served, got, err := servesB(pb); err != nil || !served {
			return FailCheck(fmt.Sprintf("control: get-request at B for B's blob served nothing (%s, %v): the refusals below say nothing", got, err))
		}
		served, before, err := servesB(pa)
		if err != nil {
			return FailCheck("get-request at A naming B's blob: " + err.Error())
		}
		if served {
			return FailCheck("get-request at A naming B's blob served B's chunks: step 1 is not scoped to the request's resource (CONTENT 3.9 §4.4)")
		}
		// The caller binds, at A, a record naming B's blob, and carries none
		// of B's bytes. A binding a caller could write never satisfies step
		// 1. The bridge re-binds A's own record when it next indexes A's file
		// (a watcher event, a read: LOCAL-FILES L-1/L-2), which would erase
		// the binding under test, so the setup's file events settle first,
		// the probe runs right after the bind, and the row confirms the
		// caller's binding still held when the probe was answered.
		time.Sleep(2500 * time.Millisecond)
		rec, err := hostfilesystem.BundleFileData{Content: hB}.ToEntity()
		if err != nil {
			return FailCheck("build record: " + err.Error())
		}
		params, resource, err := tree.CreatePutRequest(pa, &rec)
		if err != nil {
			return FailCheck("build put: " + err.Error())
		}
		putEnv, _, err := client.SendExecute(ctx, fmt.Sprintf("entity://%s/system/tree", client.RemotePeerID()), "put", params, resource)
		if err != nil {
			return FailCheck("bind at A: " + err.Error())
		}
		putResp, _ := types.ExecuteResponseDataFromEntity(putEnv.Root)
		if putResp.Status != 200 {
			return FailCheck(fmt.Sprintf("the caller's bind at A answered %d %s: the after-bind half cannot be driven", putResp.Status, errorCodeOf(putResp)))
		}
		served, after, err := servesB(pa)
		if err != nil {
			return FailCheck("get-request at A after the bind: " + err.Error())
		}
		boundEnt, _, gerr := client.TreeGet(ctx, pa)
		heldBinding := gerr == nil && boundEnt.ContentHash == rec.ContentHash
		if served {
			if got, _, derr := csDiskFile(ctx, client, pa); derr == nil && bytes.Equal(got, bodyB) {
				return FailCheck("after binding at A a record naming B's blob, A's file holds B's bytes and A serves them: a binding the caller wrote, naming content it supplied none of, was taken to disk")
			}
			return FailCheck("after binding at A a record naming B's blob, get-request at A serves B's chunks while A's file does not hold them: step 1 read a caller-writable binding (CONTENT 3.9 §4.4)")
		}
		if !heldBinding {
			return FailCheck("the caller's binding at A was replaced before the probe was answered, so the after-bind half was not driven (the row's own timing; the before-bind half passed)")
		}
		return PassCheck(fmt.Sprintf("get-request at A naming B's blob served none of it before (%s), nor while the caller's record naming it was bound at A (%s); at B it is served", before, after))
	})

	r.Run(rowCS5, func() CheckOutcome {
		body := "CS-5: bytes whose blob declares chunk_size 0"
		chunks, hs, err := v39Chunks(body)
		if err != nil {
			return FailCheck("build chunk: " + err.Error())
		}
		blob, err := v39Floor(types.TypeContentBlob, types.ContentBlobData{TotalSize: uint64(len(body)), ChunkSize: 0,
			Chunking: types.ChunkingFastCDC, Chunks: hs, Sizes: []uint64{uint64(len(body))}})
		if err != nil {
			return FailCheck("build blob: " + err.Error())
		}
		path := base + "validate-cs5.txt"
		cleanup = append(cleanup, path)
		resp, err := v39ContentWrite(ctx, client, path, blob, chunks)
		if err != nil {
			return FailCheck(err.Error())
		}
		if resp.Status != 200 {
			return FailCheck(fmt.Sprintf("the content-mode write answered %d %s: a blob declaring chunk_size 0 was refused, though reassembly does not read it", resp.Status, errorCodeOf(resp)))
		}
		got, _, err := csDiskFile(ctx, client, path)
		if err != nil {
			return FailCheck("read back: " + err.Error())
		}
		if string(got) != body {
			return FailCheck(fmt.Sprintf("the file holds %d bytes that are not the blob's", len(got)))
		}
		return PassCheck("accepted (200) and reassembled: the file holds the blob's bytes")
	})
}

func joinSemi(s []string) string {
	out := ""
	for i, x := range s {
		if i > 0 {
			out += "; "
		}
		out += x
	}
	return out
}
