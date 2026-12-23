package validate

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"go.entitychurch.org/entity-core-go/core/capability"
	"os"
	"path/filepath"
	"strings"
	"time"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/content"
	"go.entitychurch.org/entity-core-go/ext/hostfilesystem"

	"github.com/fxamacker/cbor/v2"
)

const catHostFilesystem = "host_filesystem"

// hostFilesystemNotGranted is why the category does not run.
const hostFilesystemNotGranted = "the connection grant's handlers cover host/filesystem in no entry; start the target with --files <root>:/dir and a grant over it (--host-filesystem-grant <this identity>=<root>)"

// hostFilesystemGranted reports whether some entry of the connection grant
// has handlers covering host/filesystem, read as the core reads a pattern
// (capability.MatchesPattern; a wildcard covers it, Am. 3 14.1).
func hostFilesystemGranted(grants []types.GrantEntry) bool {
	for _, g := range grants {
		excluded := false
		for _, x := range g.Handlers.Exclude {
			excluded = excluded || capability.MatchesPattern("host/filesystem", x)
		}
		if excluded {
			continue
		}
		for _, h := range g.Handlers.Include {
			if capability.MatchesPattern("host/filesystem", h) {
				return true
			}
		}
	}
	return false
}

// runLocalFiles validates the host/filesystem domain handler (v1.2 on
// CONTENT v3.6) against a remote peer. The category exercises:
//
//   - Handler manifest + per-operation registration (§3.1)
//   - Type registration in the tree (§10)
//   - read / write / list / delete round-trips
//   - v1.2 file-entity shape: Content as system/hash; no encoding sidecar
//   - CONTENT v3.6 §4.3 inline-include boundary on read (64 KiB)
//   - Cross-handler dedup: a locally-built blob hash equals what a
//     host/filesystem:read produces for the same bytes (Go-impl tests the
//     intra-impl convergence; against a sibling peer, this becomes the
//     cross-impl gate)
//   - Edit stability: a 1-byte mid-file edit reuses almost all chunks
//   - Content-mode write (dedup): write by blob-hash reference
func runLocalFiles(ctx context.Context, client *PeerClient) []CheckResult {
	r := NewCheckRunner(catHostFilesystem)

	// Discover a WRITABLE host/filesystem root the target actually advertises,
	// over the wire, and run the read/write/list/delete round-trip against
	// THAT root's real tree prefix — instead of assuming a hardcoded
	// `host/filesystem/test/` mount. Two predictability wins:
	//   - When the peer has no writable root (the common case — most runs
	//     aren't testing files), the round-trip is reported as a single clean
	//     WARN, not a wall of 404 FAILs that read like a conformance
	//     divergence. WARN (not SKIP) because SKIP counts toward the failed
	//     bucket; absent-mount is conformant, so it must not look like a fail.
	//   - When a root IS mounted, the prefix is taken from the peer's own
	//     root-config, so any mount name works — no more "mounted at docs/ but
	//     the suite hardcoded test/" mismatch.
	// The on-disk behavioral gates (V2-V4) keep their own fs-aware discovery.
	roundTripBase, roundTripRootOK := discoverWritableLocalFilesPrefix(ctx, client)

	// --- Declarations ---

	r.Declare("handler_manifest_present", "EXTENSION-HOST-FILESYSTEM §3.1")
	r.Declare("handler_manifest_decode", "EXTENSION-HOST-FILESYSTEM §3.1")
	r.Declare("handler_op_read", "EXTENSION-HOST-FILESYSTEM §3.1")
	r.Declare("handler_op_write", "EXTENSION-HOST-FILESYSTEM §3.1")
	r.Declare("handler_op_list", "EXTENSION-HOST-FILESYSTEM §3.1")
	r.Declare("handler_op_delete", "EXTENSION-HOST-FILESYSTEM §3.1")
	r.Declare("handler_op_watch", "EXTENSION-HOST-FILESYSTEM §3.1")

	r.Declare("type_file", "EXTENSION-HOST-FILESYSTEM §11")
	r.Declare("type_directory", "EXTENSION-HOST-FILESYSTEM §11")
	r.Declare("type_directory_entry", "EXTENSION-HOST-FILESYSTEM §11")
	r.Declare("type_deleted", "EXTENSION-HOST-FILESYSTEM §11")
	r.Declare("type_root_config", "EXTENSION-HOST-FILESYSTEM §11")
	r.Declare("type_watcher_config", "EXTENSION-HOST-FILESYSTEM §11")
	r.Declare("type_write_request", "EXTENSION-HOST-FILESYSTEM §11")
	r.Declare("type_watch_request", "EXTENSION-HOST-FILESYSTEM §11")

	r.Declare("root_config_present", "EXTENSION-HOST-FILESYSTEM §2.5")
	declareHFSRows(r, roundTripRootOK)

	if roundTripRootOK {
		r.Declare("read_setup_write", "EXTENSION-HOST-FILESYSTEM §4.3")
		r.Declare("read_status_200", "EXTENSION-HOST-FILESYSTEM §4.1")
		r.Declare("read_result_type", "EXTENSION-HOST-FILESYSTEM §4.1")
		r.Declare("read_content_hash", "EXTENSION-HOST-FILESYSTEM §4.1")
		r.Declare("read_blob_in_included", "CONTENT v3.6 §4.3")
		r.Declare("read_chunks_in_included_small", "CONTENT v3.6 §4.3")

		r.Declare("write_status_200", "EXTENSION-HOST-FILESYSTEM §4.3")
		r.Declare("write_written_flag", "EXTENSION-HOST-FILESYSTEM §4.3")
		r.Declare("write_read_back_blob_hash", "EXTENSION-HOST-FILESYSTEM §4.3")
		r.Declare(rowBoundRecordIsBundleEntry, lfL1Declaration)
		r.Declare(rowUnchangedBytesNotRebound, lfL2Declaration)
		r.Declare(rowCS3, lfCS3Declaration)
		r.Declare(rowCS4, lfCS4Declaration)
		r.Declare(rowCS6, lfCS6Declaration)
		declareLocalFilesContentV39(r) // CT-SIZES, CT-SCOPE, CS-5
		r.Declare("write_content_mode_dedup", "EXTENSION-HOST-FILESYSTEM §4.3")
		r.Declare("write_content_mode_held_not_admitted", "EXTENSION-HOST-FILESYSTEM §4.3")
		r.Declare("write_blob_in_included", "EXTENSION-HOST-FILESYSTEM §10.1 MUST")
		r.Declare("write_chunks_in_included_small", "EXTENSION-HOST-FILESYSTEM §10.1 MUST")
		r.Declare("write_inline_include_above_boundary", "EXTENSION-HOST-FILESYSTEM §10.1 MUST")
		r.Declare("write_rejects_neither_set", "EXTENSION-HOST-FILESYSTEM §3.2 presence rule, Appendix A (400 missing_input)")
		r.Declare("write_rejects_both_set", "EXTENSION-HOST-FILESYSTEM §3.2 presence rule, Appendix A (400 ambiguous_input)")
		r.Declare("write_content_mode_unknown_blob", "EXTENSION-HOST-FILESYSTEM §4.3")
		r.Declare("write_empty_file", "CONTENT v3.6 §3.6 boundary case; LOCAL-FILES §4.3 presence, not non-emptiness")

		r.Declare("list_status_200", "EXTENSION-HOST-FILESYSTEM §4.2")
		r.Declare("list_result_type", "EXTENSION-HOST-FILESYSTEM §4.2")
		r.Declare("list_has_children", "EXTENSION-HOST-FILESYSTEM §4.2")

		r.Declare("delete_status_200", "EXTENSION-HOST-FILESYSTEM §4.4")
		r.Declare("delete_result_type", "EXTENSION-HOST-FILESYSTEM §4.4")
		r.Declare("delete_confirmed", "EXTENSION-HOST-FILESYSTEM §4.4")

		r.Declare("content_dedup_same_blob_hash", "EXTENSION-HOST-FILESYSTEM §4.1")
		r.Declare("cross_handler_dedup_blob_hash", "CONTENT v3.6 §3.7")
		r.Declare("inline_include_boundary_below", "CONTENT v3.6 §4.3")
		r.Declare("inline_include_boundary_above", "CONTENT v3.6 §4.3")
		r.Declare("edit_stability_chunk_reuse", "CONTENT v3.6 §3.6")
	} else {
		r.Declare("roundtrip_available", "EXTENSION-HOST-FILESYSTEM §2.5")
	}

	// v1.3 behavioral gates (Phase 4-bis per spec §10.5):
	r.Declare("v1_oversized_bytes_mode_graceful", "EXTENSION-HOST-FILESYSTEM §10.5 V1")
	r.Declare("v2_watcher_fires_on_disk_edit", "EXTENSION-HOST-FILESYSTEM §10.5 V2 + §10.1 MUST-iff-declared")
	r.Declare("v3_descriptor_publish_exercised", "EXTENSION-HOST-FILESYSTEM §10.5 V3")
	r.Declare("v4_leaf_symlink_rejected", "EXTENSION-HOST-FILESYSTEM §10.5 V4 + §8.3 MUST + §865 error-code pin")
	r.Declare("v4a_list_symlinked_dir_rejected", "EXTENSION-HOST-FILESYSTEM §8.3 — `list` through a symlinked DIRECTORY escaping the root MUST be 403 path_traversal_rejected. Not a variation on V4: the escape is a directory, which a leaf-only defense passes straight through. This is the literal original finding.")
	r.Declare("v4b_write_leaf_symlink_rejected", "EXTENSION-HOST-FILESYSTEM §8.3 — `write` through a leaf symlink MUST be 403 path_traversal_rejected (following it clobbers a file outside the sandbox)")
	r.Declare("v4c_delete_leaf_symlink_rejected", "EXTENSION-HOST-FILESYSTEM §8.3 — `delete` through a leaf symlink MUST be 403 path_traversal_rejected (following it unlinks the target, not the link)")

	// --- Step 1: Handler manifest ---

	r.Run("handler_manifest_present", func() CheckOutcome {
		return optionalManifestPresent(ctx, client, r, "system/handler/host/filesystem", "host/filesystem")
	})

	r.Run("handler_manifest_decode", func() CheckOutcome {
		if out, ok := r.Require("handler_manifest_present"); !ok {
			return out
		}
		ent := r.Load("manifest_entity").(entity.Entity)
		handlerData, err := types.HandlerInterfaceDataFromEntity(ent)
		if err != nil {
			return FailCheck("could not decode handler manifest: " + err.Error())
		}
		r.Store("handler_data", handlerData)
		return PassCheck("handler manifest decoded successfully")
	})

	for _, op := range []string{"read", "write", "list", "delete"} {
		op := op
		r.Run("handler_op_"+op, func() CheckOutcome {
			if out, ok := r.Require("handler_manifest_decode"); !ok {
				return out
			}
			handlerData := r.Load("handler_data").(types.HandlerInterfaceData)
			if _, exists := handlerData.Operations[op]; !exists {
				return FailCheck("host/filesystem handler missing operation: " + op)
			}
			return PassCheck("host/filesystem handler has operation: " + op)
		})
	}

	// watch is MUST-iff-declared per v1.3 §10.1 L2 — impls without a
	// working watcher MUST omit it from the manifest rather than ship a
	// silently-non-functional handler. Mirror the V2 behavioral check's
	// skip-with-WARN pattern: absent = conformant interim per L2; present
	// = handler must actually support it (V2 exercises this on disk).
	// Per Python's B-1 pushback.
	r.Run("handler_op_watch", func() CheckOutcome {
		if out, ok := r.Require("handler_manifest_decode"); !ok {
			return out
		}
		handlerData := r.Load("handler_data").(types.HandlerInterfaceData)
		if _, exists := handlerData.Operations["watch"]; !exists {
			return WarnCheck("watch not in manifest — per v1.3 §10.1 L2 MUST-iff-declared this is conformant; behavioral V2 also skips with WARN")
		}
		return PassCheck("host/filesystem handler has operation: watch")
	})

	// --- Step 2: Type registration ---

	typeChecks := []struct{ name, path string }{
		{"file", "system/type/host/filesystem/file"},
		{"directory", "system/type/host/filesystem/directory"},
		{"directory_entry", "system/type/host/filesystem/directory/entry"},
		{"deleted", "system/type/host/filesystem/deleted"},
		{"root_config", "system/type/host/filesystem/root-config"},
		{"watcher_config", "system/type/host/filesystem/watcher-config"},
		{"write_request", "system/type/host/filesystem/write-request"},
		{"watch_request", "system/type/host/filesystem/watch-request"},
	}
	for _, tc := range typeChecks {
		tc := tc
		r.Run("type_"+tc.name, func() CheckOutcome {
			_, _, err := client.TreeGet(ctx, tc.path)
			if err != nil {
				return FailCheck("type not registered: " + tc.path)
			}
			return PassCheck("type registered: " + tc.path)
		})
	}

	// --- Step 3: Root config presence ---

	r.Run("root_config_present", func() CheckOutcome {
		roots := advertisedRoots(ctx, client)
		if len(roots) == 0 {
			return WarnCheck("no root configuration found under system/config/host/filesystem/")
		}
		return PassCheck(fmt.Sprintf("found %d root configuration(s) under system/config/host/filesystem/", len(roots)))
	})

	// --- Step 4: Read round-trip ---

	if roundTripRootOK {
		const readBody = "validation read test content"
		r.Run("read_setup_write", func() CheckOutcome {
			_, _, err := localFilesExecuteWrite(ctx, client, []byte(readBody), nil, true, roundTripBase+"validate-read.txt")
			if err != nil {
				return FailCheck("setup write failed: " + err.Error())
			}
			return PassCheck("setup write for read test succeeded")
		})

		r.Run("read_status_200", func() CheckOutcome {
			if out, ok := r.Require("read_setup_write"); !ok {
				return out
			}
			respData, env, err := localFilesExecuteSimple(ctx, client, "read", roundTripBase+"validate-read.txt")
			if err != nil {
				return FailCheck("read failed: " + err.Error())
			}
			if respData.Status != 200 {
				return FailCheck(fmt.Sprintf("read returned status %d", respData.Status))
			}
			r.Store("read_resp", respData)
			r.Store("read_env", env)
			return PassCheck("read operation returned 200")
		})

		r.Run("read_result_type", func() CheckOutcome {
			if out, ok := r.Require("read_status_200"); !ok {
				return out
			}
			respData := r.Load("read_resp").(types.ExecuteResponseData)
			resultEnt, err := decodeResultEntity(respData.Result)
			if err != nil {
				return FailCheck("decode result entity: " + err.Error())
			}
			if resultEnt.Type != hostfilesystem.TypeFile {
				return FailCheck(fmt.Sprintf("expected %s, got %s", hostfilesystem.TypeFile, resultEnt.Type))
			}
			r.Store("read_result_entity", resultEnt)
			return PassCheck("read result type is host/filesystem/file")
		})

		r.Run("read_content_hash", func() CheckOutcome {
			if out, ok := r.Require("read_result_type"); !ok {
				return out
			}
			resultEnt := r.Load("read_result_entity").(entity.Entity)
			var fileData hostfilesystem.FileData
			if err := ecf.Decode(resultEnt.Data, &fileData); err != nil {
				return FailCheck("decode file data: " + err.Error())
			}
			if fileData.Content.IsZero() {
				return FailCheck("v1.2 file entity must carry a non-zero content blob hash")
			}
			r.Store("read_file_data", fileData)
			return PassCheck("read returned a non-zero content blob hash")
		})

		r.Run("read_blob_in_included", func() CheckOutcome {
			if out, ok := r.Require("read_content_hash"); !ok {
				return out
			}
			fileData := r.Load("read_file_data").(hostfilesystem.FileData)
			env := r.Load("read_env").(entity.Envelope)
			if _, ok := env.Included[fileData.Content]; !ok {
				return FailCheck("§4.3: blob entity should be present in response Included")
			}
			return PassCheck("blob entity present in response Included")
		})

		r.Run("read_chunks_in_included_small", func() CheckOutcome {
			if out, ok := r.Require("read_blob_in_included"); !ok {
				return out
			}
			fileData := r.Load("read_file_data").(hostfilesystem.FileData)
			env := r.Load("read_env").(entity.Envelope)
			blob, err := decodeBlob(env.Included[fileData.Content])
			if err != nil {
				return FailCheck("decode blob from Included: " + err.Error())
			}
			if blob.TotalSize > types.InlineThreshold {
				return SkipCheck("read body exceeds INLINE_THRESHOLD; small-file inline path not exercised")
			}
			for _, ch := range blob.Chunks {
				if _, ok := env.Included[ch]; !ok {
					return FailCheck(fmt.Sprintf("§4.3: chunk %x missing from Included for small file", ch.Digest[:8]))
				}
			}
			return PassCheck(fmt.Sprintf("§4.3: all %d chunks present in Included for size %d ≤ INLINE_THRESHOLD", len(blob.Chunks), blob.TotalSize))
		})

		// --- Step 5: Write round-trip ---

		const writeBody = "write validation round-trip"
		var writeBlobHash hash.Hash
		// The write's §4.3 inline-include (the blob, and its chunks: the body
		// is far under the threshold) — what write_content_mode_dedup carries.
		var writeIncluded map[hash.Hash]entity.Entity
		r.Run("write_status_200", func() CheckOutcome {
			respData, wenv, err := localFilesExecuteWrite(ctx, client, []byte(writeBody), nil, false, roundTripBase+"validate-write.txt")
			if err != nil {
				return FailCheck("write failed: " + err.Error())
			}
			if respData.Status != 200 {
				return FailCheck(fmt.Sprintf("write returned status %d", respData.Status))
			}
			r.Store("write_resp", respData)
			writeIncluded = wenv.Included
			return PassCheck("write operation returned 200")
		})

		r.Run("write_written_flag", func() CheckOutcome {
			if out, ok := r.Require("write_status_200"); !ok {
				return out
			}
			resp := r.Load("write_resp").(types.ExecuteResponseData)
			resultEnt, _ := decodeResultEntity(resp.Result)
			var fileData hostfilesystem.FileData
			if err := ecf.Decode(resultEnt.Data, &fileData); err != nil {
				return FailCheck("decode write file data: " + err.Error())
			}
			if !fileData.Written {
				return FailCheck("write response missing written=true")
			}
			writeBlobHash = fileData.Content
			return PassCheck("write response has written=true")
		})

		r.Run("write_read_back_blob_hash", func() CheckOutcome {
			if out, ok := r.Require("write_written_flag"); !ok {
				return out
			}
			respData, _, err := localFilesExecuteSimple(ctx, client, "read", roundTripBase+"validate-write.txt")
			if err != nil || respData.Status != 200 {
				return FailCheck("read-back failed")
			}
			ent, _ := decodeResultEntity(respData.Result)
			var fd hostfilesystem.FileData
			if err := ecf.Decode(ent.Data, &fd); err != nil {
				return FailCheck("decode read-back: " + err.Error())
			}
			if fd.Content != writeBlobHash {
				return FailCheck(fmt.Sprintf("read-back blob hash differs from write: %v vs %v", fd.Content, writeBlobHash))
			}
			return PassCheck("write→read round-trip preserves blob hash")
		})

		// L-1 and L-2 (the read-through draft §11a, DRAFT 4, now targeting DOMAIN-LOCAL-FILES 1.7): what the write
		// above BOUND at the path, as distinct from what it returned, and a
		// second save of the same bytes. Both are read over the wire with a
		// tree get, so they need no access to the peer's disk.
		r.Run(rowBoundRecordIsBundleEntry, func() CheckOutcome {
			if out, ok := r.Require("write_status_200"); !ok {
				return out
			}
			return boundRecordIsBundleEntry(ctx, client, roundTripBase+"validate-write.txt", []byte(writeBody))
		})
		r.Run(rowUnchangedBytesNotRebound, func() CheckOutcome {
			if out, ok := r.Require("write_status_200"); !ok {
				return out
			}
			return unchangedBytesNotRebound(ctx, client, roundTripBase+"validate-write.txt", []byte(writeBody))
		})

		// CS-3, CS-4, CS-6: a remote write's chunk_size and chunking are the
		// sender's claim, and the reverse write survives both.
		runLocalFilesChunkSize(ctx, r, client, roundTripBase)

		// CONTENT 3.9 §2.1 and §4.4 at the file bridge (CT-SIZES, CT-SCOPE),
		// and §3.3's CS-5.
		runLocalFilesContentV39(ctx, r, client, roundTripBase)

		// Write-side inline-include: DOMAIN-LOCAL-FILES v1.3 §10.1 promotes
		// CONTENT v3.6 §4.3 SHOULD → MUST at the host/filesystem surface for BOTH
		// read and write. Read-side checks above; these three close the write
		// half of the surface.
		r.Run("write_blob_in_included", func() CheckOutcome {
			respData, env, err := localFilesExecuteWrite(ctx, client, []byte("write inline-include blob test"), nil, true, roundTripBase+"validate-write-inline.txt")
			if err != nil || respData.Status != 200 {
				return FailCheck("write failed: " + fmt.Sprintf("status=%d err=%v", respData.Status, err))
			}
			ent, _ := decodeResultEntity(respData.Result)
			var fd hostfilesystem.FileData
			if err := ecf.Decode(ent.Data, &fd); err != nil {
				return FailCheck("decode file data: " + err.Error())
			}
			if _, ok := env.Included[fd.Content]; !ok {
				return FailCheck("§10.1 MUST: write response Included is missing the blob entity")
			}
			return PassCheck("write response Included contains the blob entity")
		})

		r.Run("write_chunks_in_included_small", func() CheckOutcome {
			body := bytes.Repeat([]byte{'W'}, int(types.InlineThreshold))
			respData, env, err := localFilesExecuteWrite(ctx, client, body, nil, true, roundTripBase+"validate-write-small.bin")
			if err != nil || respData.Status != 200 {
				return FailCheck("write failed")
			}
			ent, _ := decodeResultEntity(respData.Result)
			var fd hostfilesystem.FileData
			if err := ecf.Decode(ent.Data, &fd); err != nil {
				return FailCheck("decode file data: " + err.Error())
			}
			blobEnt, ok := env.Included[fd.Content]
			if !ok {
				return FailCheck("blob entity missing from write response Included at INLINE_THRESHOLD")
			}
			blob, err := decodeBlob(blobEnt)
			if err != nil {
				return FailCheck("decode blob: " + err.Error())
			}
			for _, ch := range blob.Chunks {
				if _, ok := env.Included[ch]; !ok {
					return FailCheck(fmt.Sprintf("§10.1 MUST: chunk %x missing from write response Included at total_size = INLINE_THRESHOLD", ch.Digest[:8]))
				}
			}
			return PassCheck(fmt.Sprintf("§10.1 MUST: write response includes all %d chunks at total_size = INLINE_THRESHOLD", len(blob.Chunks)))
		})

		r.Run("write_inline_include_above_boundary", func() CheckOutcome {
			body := bytes.Repeat([]byte{'X'}, int(types.InlineThreshold)+1)
			respData, env, err := localFilesExecuteWrite(ctx, client, body, nil, true, roundTripBase+"validate-write-large.bin")
			if err != nil || respData.Status != 200 {
				return FailCheck("write failed")
			}
			ent, _ := decodeResultEntity(respData.Result)
			var fd hostfilesystem.FileData
			if err := ecf.Decode(ent.Data, &fd); err != nil {
				return FailCheck("decode file data: " + err.Error())
			}
			blobEnt, ok := env.Included[fd.Content]
			if !ok {
				return FailCheck("blob entity must remain in Included above the threshold (CONTENT §5.2 MUST)")
			}
			blob, err := decodeBlob(blobEnt)
			if err != nil {
				return FailCheck("decode blob: " + err.Error())
			}
			for _, ch := range blob.Chunks {
				if _, ok := env.Included[ch]; ok {
					return FailCheck(fmt.Sprintf("§10.1: chunk %x should NOT be in write Included above INLINE_THRESHOLD", ch.Digest[:8]))
				}
			}
			return PassCheck(fmt.Sprintf("§10.1: write of size = INLINE_THRESHOLD+1 (%d) → blob included; chunks not inlined", types.InlineThreshold+1))
		})

		// Edge cases — divergence-prone spots where impls are most likely to
		// differ. Each check pins a spec-defined behavior that's easy to
		// implement wrong if not specifically tested.

		r.Run("write_rejects_neither_set", func() CheckOutcome {
			// Spec v1.4 §3.2, Appendix A: neither-set ⇒ 400 missing_input —
			// the code, never a label in the message.
			d := hostfilesystem.WriteRequestData{CreateDirs: true}
			raw, _ := ecf.Encode(d)
			paramsEnt, _ := entity.NewEntity(hostfilesystem.TypeWriteRequest, cbor.RawMessage(raw))
			uri := fmt.Sprintf("entity://%s/host/filesystem", client.RemotePeerID())
			env, _, err := client.SendExecute(ctx, uri, "write", paramsEnt, &types.ResourceTarget{Targets: []string{roundTripBase + "edge-neither.txt"}})
			if err != nil {
				return FailCheck("wire error: " + err.Error())
			}
			respData, _ := types.ExecuteResponseDataFromEntity(env.Root)
			if respData.Status != 400 || errorCodeOf(respData) != "missing_input" {
				return FailCheck(fmt.Sprintf("§3.2: neither-set should return 400 missing_input, got %d %q", respData.Status, errorCodeOf(respData)))
			}
			return PassCheck("§3.2: neither bytes nor content set → 400 missing_input as required")
		})

		r.Run("write_rejects_both_set", func() CheckOutcome {
			// Spec v1.4 §3.2, Appendix A: both-set ⇒ 400 ambiguous_input.
			// Use a real blob hash to make the request well-formed except for
			// the both-set violation (avoids ambiguity with "unknown blob").
			realHash := localBuildBlobHash([]byte("for both-set test"))
			d := hostfilesystem.WriteRequestData{Bytes: []byte("conflicting"), Content: &realHash, CreateDirs: true}
			raw, _ := ecf.Encode(d)
			paramsEnt, _ := entity.NewEntity(hostfilesystem.TypeWriteRequest, cbor.RawMessage(raw))
			uri := fmt.Sprintf("entity://%s/host/filesystem", client.RemotePeerID())
			env, _, err := client.SendExecute(ctx, uri, "write", paramsEnt, &types.ResourceTarget{Targets: []string{roundTripBase + "edge-both.txt"}})
			if err != nil {
				return FailCheck("wire error: " + err.Error())
			}
			respData, _ := types.ExecuteResponseDataFromEntity(env.Root)
			if respData.Status != 400 || errorCodeOf(respData) != "ambiguous_input" {
				return FailCheck(fmt.Sprintf("§3.2: both-set should return 400 ambiguous_input, got %d %q", respData.Status, errorCodeOf(respData)))
			}
			return PassCheck("§3.2: both bytes and content set → 400 ambiguous_input as required")
		})

		r.Run("write_content_mode_unknown_blob", func() CheckOutcome {
			// Spec §4.3 content-mode: blob not in store ⇒ 404 content_not_found.
			// Use a hash that's deterministically not present (a unique tag we
			// just generated and never ingested).
			unknownHash := localBuildBlobHash([]byte("edge-unknown-blob-tag-never-written-here"))
			respData, _, err := localFilesExecuteWrite(ctx, client, nil, &unknownHash, true, roundTripBase+"edge-unknown.txt")
			if err != nil {
				return FailCheck("wire error: " + err.Error())
			}
			if respData.Status != 404 {
				return FailCheck(fmt.Sprintf("§4.3: content-mode with unknown blob should return 404, got %d", respData.Status))
			}
			return PassCheck("§4.3: content-mode with unknown blob → 404 as required")
		})

		r.Run("write_empty_file", func() CheckOutcome {
			// Bytes-mode write with 0-length payload. The chunker may produce
			// 0 chunks; the blob has total_size 0. Read-back must reassemble
			// to empty bytes and the disk file must be 0 bytes.
			//
			// The member is written raw (ocWriteRaw): WriteRequestData's
			// omitempty drops an empty slice, so this row used to send a
			// request with NEITHER input and accept the 400 it earned as
			// "one valid reading" — it never tested a zero-byte write.
			// LOCAL-FILES §4.3 pins the reading: presence, not
			// non-emptiness, so a present empty `bytes` is 200.
			respData, env, err := ocWriteRaw(ctx, client, roundTripBase+"edge-empty.txt", []byte{})
			if err != nil {
				return FailCheck("wire error: " + err.Error())
			}
			if respData.Status != 200 {
				return FailCheck(fmt.Sprintf("§4.3: a present, empty `bytes` is a zero-byte write (presence, not len > 0), want 200, got %d %q", respData.Status, errorCodeOf(respData)))
			}
			ent, _ := decodeResultEntity(respData.Result)
			var fd hostfilesystem.FileData
			if err := ecf.Decode(ent.Data, &fd); err != nil {
				return FailCheck("decode file data: " + err.Error())
			}
			if fd.Size != 0 {
				return FailCheck(fmt.Sprintf("empty write: file entity size = %d (expected 0)", fd.Size))
			}
			blobEnt, ok := env.Included[fd.Content]
			if !ok {
				return FailCheck("empty write: blob not in Included")
			}
			blob, err := decodeBlob(blobEnt)
			if err != nil {
				return FailCheck("decode blob: " + err.Error())
			}
			if blob.TotalSize != 0 {
				return FailCheck(fmt.Sprintf("empty write: blob total_size = %d (expected 0)", blob.TotalSize))
			}
			return PassCheck(fmt.Sprintf("empty write succeeded — file size 0, blob total_size 0, chunks=%d", len(blob.Chunks)))
		})

		r.Run("write_content_mode_held_not_admitted", func() CheckOutcome {
			if out, ok := r.Require("write_written_flag"); !ok {
				return out
			}
			// A-67 §15.5: the blob the earlier bytes-mode write stored is
			// HELD, but bound at neither system/content/{hex(H)} nor supplied
			// here, so naming its hash admits it for no caller, whatever its
			// grant: 404 content_not_found, the answer for not held. A 200 is
			// a write grant reading the store by hash.
			respData, _, err := localFilesExecuteWriteCarrying(ctx, client, nil, &writeBlobHash, false, roundTripBase+"validate-not-admitted.txt", nil)
			if err != nil {
				return FailCheck("content-mode write failed: " + err.Error())
			}
			if respData.Status != 404 {
				return FailCheck(fmt.Sprintf("content-mode write of a held, unsupplied, unbound blob returned %d, want 404 content_not_found", respData.Status))
			}
			if code := errorCodeOf(respData); code != "content_not_found" {
				return FailCheck(fmt.Sprintf("content-mode write of a held, unsupplied, unbound blob: code %q, want content_not_found", code))
			}
			return PassCheck("a held blob named by hash, neither supplied nor readable in system/content, is 404 content_not_found")
		})

		r.Run("write_content_mode_dedup", func() CheckOutcome {
			if out, ok := r.Require("write_written_flag"); !ok {
				return out
			}
			// Reuse the blob from the previous write — content-mode write
			// projects the same bytes to a new path via hash reference, no
			// re-transmit of the payload. A-67 §15.5: a held blob is admitted
			// by its hash only when supplied, or bound at
			// system/content/{hex(H)} and readable there; the earlier write
			// binds it at neither, so the row carries the blob and chunks
			// that write returned. A 404 content_not_found without them is
			// the hole closed, not a regression.
			respData, _, err := localFilesExecuteWriteCarrying(ctx, client, nil, &writeBlobHash, false, roundTripBase+"validate-dedup.txt", writeIncluded)
			if err != nil {
				return FailCheck("content-mode write failed: " + err.Error())
			}
			if respData.Status != 200 {
				return FailCheck(fmt.Sprintf("content-mode write returned status %d", respData.Status))
			}
			ent, _ := decodeResultEntity(respData.Result)
			var fd hostfilesystem.FileData
			if err := ecf.Decode(ent.Data, &fd); err != nil {
				return FailCheck("decode dedup file data: " + err.Error())
			}
			if fd.Content != writeBlobHash {
				return FailCheck("content-mode write should preserve input blob hash")
			}
			return PassCheck("content-mode write succeeded and preserved input blob hash")
		})

		// --- Step 6: List ---

		r.Run("list_status_200", func() CheckOutcome {
			respData, _, err := localFilesExecuteSimple(ctx, client, "list", roundTripBase)
			if err != nil {
				return FailCheck("list failed: " + err.Error())
			}
			if respData.Status != 200 {
				return FailCheck(fmt.Sprintf("list returned status %d", respData.Status))
			}
			r.Store("list_resp", respData)
			return PassCheck("list operation returned 200")
		})

		r.Run("list_result_type", func() CheckOutcome {
			if out, ok := r.Require("list_status_200"); !ok {
				return out
			}
			resp := r.Load("list_resp").(types.ExecuteResponseData)
			resultEnt, _ := decodeResultEntity(resp.Result)
			if resultEnt.Type != hostfilesystem.TypeDirectory {
				return FailCheck(fmt.Sprintf("expected %s, got %s", hostfilesystem.TypeDirectory, resultEnt.Type))
			}
			r.Store("list_result_entity", resultEnt)
			return PassCheck("list result type is host/filesystem/directory")
		})

		r.Run("list_has_children", func() CheckOutcome {
			if out, ok := r.Require("list_result_type"); !ok {
				return out
			}
			resultEnt := r.Load("list_result_entity").(entity.Entity)
			var dirData hostfilesystem.DirectoryData
			if err := ecf.Decode(resultEnt.Data, &dirData); err == nil && len(dirData.Children) > 0 {
				return PassCheck(fmt.Sprintf("directory listing has %d entries", len(dirData.Children)))
			}
			return WarnCheck("directory listing has no children")
		})

		// --- Step 7: Delete ---

		r.Run("delete_status_200", func() CheckOutcome {
			_, _, _ = localFilesExecuteWrite(ctx, client, []byte("to be deleted"), nil, true, roundTripBase+"validate-delete.txt")
			respData, _, err := localFilesExecuteSimple(ctx, client, "delete", roundTripBase+"validate-delete.txt")
			if err != nil {
				return FailCheck("delete failed: " + err.Error())
			}
			if respData.Status != 200 {
				return FailCheck(fmt.Sprintf("delete returned status %d", respData.Status))
			}
			r.Store("delete_resp", respData)
			return PassCheck("delete operation returned 200")
		})

		r.Run("delete_result_type", func() CheckOutcome {
			if out, ok := r.Require("delete_status_200"); !ok {
				return out
			}
			resp := r.Load("delete_resp").(types.ExecuteResponseData)
			resultEnt, _ := decodeResultEntity(resp.Result)
			if resultEnt.Type != hostfilesystem.TypeDeleted {
				return FailCheck(fmt.Sprintf("expected %s, got %s", hostfilesystem.TypeDeleted, resultEnt.Type))
			}
			return PassCheck("delete result type is host/filesystem/deleted")
		})

		r.Run("delete_confirmed", func() CheckOutcome {
			if out, ok := r.Require("delete_status_200"); !ok {
				return out
			}
			respData, _, err := localFilesExecuteSimple(ctx, client, "read", roundTripBase+"validate-delete.txt")
			if err == nil && respData.Status == 404 {
				return PassCheck("file returns 404 after delete")
			}
			return WarnCheck("file may not be fully removed after delete")
		})

		// --- Step 8: Dedup + cross-handler convergence ---

		const dedupBody = "dedup validation content"
		r.Run("content_dedup_same_blob_hash", func() CheckOutcome {
			_, _, _ = localFilesExecuteWrite(ctx, client, []byte(dedupBody), nil, true, roundTripBase+"dedup-a.txt")
			_, _, _ = localFilesExecuteWrite(ctx, client, []byte(dedupBody), nil, true, roundTripBase+"dedup-b.txt")

			respA, _, errA := localFilesExecuteSimple(ctx, client, "read", roundTripBase+"dedup-a.txt")
			respB, _, errB := localFilesExecuteSimple(ctx, client, "read", roundTripBase+"dedup-b.txt")
			if errA != nil || errB != nil || respA.Status != 200 || respB.Status != 200 {
				return SkipCheck("could not read both dedup test files")
			}

			entA, _ := decodeResultEntity(respA.Result)
			entB, _ := decodeResultEntity(respB.Result)
			var fdA, fdB hostfilesystem.FileData
			ecf.Decode(entA.Data, &fdA)
			ecf.Decode(entB.Data, &fdB)

			if fdA.Content.IsZero() || fdB.Content.IsZero() {
				return SkipCheck("content blob hash not populated")
			}
			if fdA.Content == fdB.Content {
				return PassCheck("identical content produces same blob hash (dedup works)")
			}
			return FailCheck("identical content produced different blob hashes")
		})

		r.Run("cross_handler_dedup_blob_hash", func() CheckOutcome {
			if out, ok := r.Require("content_dedup_same_blob_hash"); !ok {
				return out
			}
			// Build the same blob locally via the same shared substrate. A
			// conformant peer's host/filesystem:read must produce the byte-identical
			// blob hash. Tests intra-impl convergence; against a sibling peer,
			// this becomes the CONTENT §3.7 cross-impl gate.
			respData, _, err := localFilesExecuteSimple(ctx, client, "read", roundTripBase+"dedup-a.txt")
			if err != nil || respData.Status != 200 {
				return SkipCheck("read failed")
			}
			ent, _ := decodeResultEntity(respData.Result)
			var fd hostfilesystem.FileData
			if err := ecf.Decode(ent.Data, &fd); err != nil {
				return FailCheck("decode file data: " + err.Error())
			}

			expected := localBuildBlobHash([]byte(dedupBody))
			if fd.Content != expected {
				return FailCheck(fmt.Sprintf("host/filesystem:read blob hash %x diverges from local-built %x", fd.Content.Digest[:8], expected.Digest[:8]))
			}
			return PassCheck("host/filesystem:read converges with ext/content substrate on blob hash")
		})

		// --- Step 9: Inline-include boundary at 64 KiB ---

		r.Run("inline_include_boundary_below", func() CheckOutcome {
			body := bytes.Repeat([]byte{'A'}, int(types.InlineThreshold))
			_, _, err := localFilesExecuteWrite(ctx, client, body, nil, true, roundTripBase+"inline-64k.bin")
			if err != nil {
				return FailCheck("setup write failed: " + err.Error())
			}
			respData, env, err := localFilesExecuteSimple(ctx, client, "read", roundTripBase+"inline-64k.bin")
			if err != nil || respData.Status != 200 {
				return FailCheck("read failed")
			}
			resultEnt, _ := decodeResultEntity(respData.Result)
			var fd hostfilesystem.FileData
			if err := ecf.Decode(resultEnt.Data, &fd); err != nil {
				return FailCheck("decode file data: " + err.Error())
			}
			blobEnt, ok := env.Included[fd.Content]
			if !ok {
				return FailCheck("blob entity missing from Included at INLINE_THRESHOLD")
			}
			blob, err := decodeBlob(blobEnt)
			if err != nil {
				return FailCheck("decode blob: " + err.Error())
			}
			for _, ch := range blob.Chunks {
				if _, ok := env.Included[ch]; !ok {
					return FailCheck(fmt.Sprintf("§4.3: chunk %x missing from Included at size = INLINE_THRESHOLD", ch.Digest[:8]))
				}
			}
			return PassCheck(fmt.Sprintf("§4.3: size = INLINE_THRESHOLD (%d) → all %d chunks inlined", types.InlineThreshold, len(blob.Chunks)))
		})

		r.Run("inline_include_boundary_above", func() CheckOutcome {
			body := bytes.Repeat([]byte{'B'}, int(types.InlineThreshold)+1)
			_, _, err := localFilesExecuteWrite(ctx, client, body, nil, true, roundTripBase+"inline-64k-plus-1.bin")
			if err != nil {
				return FailCheck("setup write failed: " + err.Error())
			}
			respData, env, err := localFilesExecuteSimple(ctx, client, "read", roundTripBase+"inline-64k-plus-1.bin")
			if err != nil || respData.Status != 200 {
				return FailCheck("read failed")
			}
			resultEnt, _ := decodeResultEntity(respData.Result)
			var fd hostfilesystem.FileData
			if err := ecf.Decode(resultEnt.Data, &fd); err != nil {
				return FailCheck("decode file data: " + err.Error())
			}
			if _, ok := env.Included[fd.Content]; !ok {
				return FailCheck("blob entity should still be in Included above the threshold")
			}
			blobEnt := env.Included[fd.Content]
			blob, err := decodeBlob(blobEnt)
			if err != nil {
				return FailCheck("decode blob: " + err.Error())
			}
			// Above INLINE_THRESHOLD chunks MUST NOT be auto-included.
			for _, ch := range blob.Chunks {
				if _, ok := env.Included[ch]; ok {
					return FailCheck(fmt.Sprintf("§4.3: chunk %x should NOT be in Included above INLINE_THRESHOLD", ch.Digest[:8]))
				}
			}
			return PassCheck(fmt.Sprintf("§4.3: size = INLINE_THRESHOLD+1 (%d) → blob included; chunks not inlined", types.InlineThreshold+1))
		})

		// --- Step 10: Edit stability ---

		r.Run("edit_stability_chunk_reuse", func() CheckOutcome {
			// Build a body large enough to chunk (a few MB so FastCDC
			// produces multiple chunks). The 1-byte edit should disturb at
			// most one chunk boundary.
			const bodySize = 6 * 1024 * 1024 // 6 MiB
			body := make([]byte, bodySize)
			for i := range body {
				body[i] = byte(i % 251)
			}

			_, _, err := localFilesExecuteWrite(ctx, client, body, nil, true, roundTripBase+"edit-base.bin")
			if err != nil {
				return FailCheck("base write failed: " + err.Error())
			}
			respA, _, err := localFilesExecuteSimple(ctx, client, "read", roundTripBase+"edit-base.bin")
			if err != nil || respA.Status != 200 {
				return FailCheck("base read failed")
			}
			entA, _ := decodeResultEntity(respA.Result)
			var fdA hostfilesystem.FileData
			ecf.Decode(entA.Data, &fdA)

			// Read-back included blob carries the chunk list.
			respA2, envA, _ := localFilesExecuteSimple(ctx, client, "read", roundTripBase+"edit-base.bin")
			_ = respA2
			blobA, ok := envA.Included[fdA.Content]
			if !ok {
				return SkipCheck("base blob not in Included (size above threshold); cannot inspect chunk list")
			}
			baseChunks, err := decodeBlobChunks(blobA)
			if err != nil {
				return FailCheck("decode base chunk list: " + err.Error())
			}

			// Flip a single byte in the middle.
			edited := make([]byte, len(body))
			copy(edited, body)
			edited[len(edited)/2] ^= 0xFF

			_, _, err = localFilesExecuteWrite(ctx, client, edited, nil, true, roundTripBase+"edit-edited.bin")
			if err != nil {
				return FailCheck("edited write failed: " + err.Error())
			}
			respB, envB, err := localFilesExecuteSimple(ctx, client, "read", roundTripBase+"edit-edited.bin")
			if err != nil || respB.Status != 200 {
				return FailCheck("edited read failed")
			}
			entB, _ := decodeResultEntity(respB.Result)
			var fdB hostfilesystem.FileData
			ecf.Decode(entB.Data, &fdB)
			blobB, ok := envB.Included[fdB.Content]
			if !ok {
				return SkipCheck("edited blob not in Included")
			}
			editChunks, err := decodeBlobChunks(blobB)
			if err != nil {
				return FailCheck("decode edited chunk list: " + err.Error())
			}

			baseSet := make(map[hash.Hash]struct{}, len(baseChunks))
			for _, c := range baseChunks {
				baseSet[c] = struct{}{}
			}
			reused := 0
			for _, c := range editChunks {
				if _, ok := baseSet[c]; ok {
					reused++
				}
			}
			// FastCDC edit-stability claim: a 1-byte change in the interior of a
			// large file disturbs at most a handful of chunks. The 75% threshold
			// here is a Go-chosen heuristic over an ad-hoc file, NOT a spec MUST —
			// the authoritative, deterministic gate is the CONTENT v3.6 §3.6
			// gear-table + edit-stability vector in the `content` category, where
			// boundaries are pinned. So a low reuse on this ad-hoc file is a WARN
			// (worth a look), not a conformance FAIL.
			minReuse := (len(editChunks) * 3) / 4
			if reused < minReuse {
				return WarnCheck(fmt.Sprintf("edit stability: reused %d / %d chunks on an ad-hoc file (below the %d heuristic) — the authoritative gate is the §3.6 edit-stability vector in `content`", reused, len(editChunks), minReuse))
			}
			return PassCheck(fmt.Sprintf("edit stability: 1-byte edit reused %d / %d chunks", reused, len(editChunks)))
		})
	} else {
		r.Run("roundtrip_available", func() CheckOutcome {
			return WarnCheck("no writable host/filesystem root advertised by target — " +
				"read/write/list/delete round-trip skipped. Most runs don't mount files, " +
				"so this is expected; to exercise it, start the peer with " +
				"`--files <name>:/dir:host/filesystem/<prefix>/` (the FULL tree prefix).")
		})
	}

	// --- v1.3 behavioral gates (§10.5 Phase 4-bis) ---

	// V1: oversized bytes-mode write must surface a graceful error
	// (wire-frame-too-large at the local SDK or 400/413 at the handler),
	// not a crash / panic / hung connection. Per spec §10.5 V1.
	r.Run("v1_oversized_bytes_mode_graceful", func() CheckOutcome {
		// 20 MiB random — above the V7 default 16 MiB frame max.
		body := make([]byte, 20*1024*1024)
		_, _ = rand.Read(body)
		respData, _, err := localFilesExecuteWrite(ctx, client, body, nil, true, "host/filesystem/test/v1-oversize.bin")
		if err != nil {
			// Wire-layer rejection is the graceful path — connection stays
			// alive, caller gets a diagnosable error. The conformant property
			// is "a clean error, not a crash/hang", independent of the exact
			// phrasing (matching Go's specific "frame too large" string would
			// be a Go-convention gate, not a spec one). We got here with the
			// connection intact and an error in hand, so it's graceful.
			return PassCheck(fmt.Sprintf("§10.5 V1: oversized bytes-mode rejected gracefully at wire layer: %s", err.Error()))
		}
		if respData.Status == 400 || respData.Status == 413 {
			return PassCheck(fmt.Sprintf("§10.5 V1: oversized bytes-mode returned status %d (handler-level rejection)", respData.Status))
		}
		if respData.Status == 200 {
			return FailCheck("§10.5 V1: oversized bytes-mode (20 MiB) returned 200 — impl accepts payloads above the documented wire-frame ceiling; verify or document a peer-side raise")
		}
		return WarnCheck(fmt.Sprintf("§10.5 V1: oversized bytes-mode returned unexpected status %d (not a crash; review)", respData.Status))
	})

	// V2: watcher behavioral check — write to disk bypassing the handler,
	// wait debounce + safety, assert the tree contains the file entity.
	// SKIP if watch isn't declared (L2 MUST-iff-declared makes that a
	// conformant choice); FAIL if declared but propagation doesn't happen.
	r.Run("v2_watcher_fires_on_disk_edit", func() CheckOutcome {
		if out, ok := r.Require("handler_manifest_decode"); !ok {
			return out
		}
		handlerData := r.Load("handler_data").(types.HandlerInterfaceData)
		if _, declared := handlerData.Operations["watch"]; !declared {
			return WarnCheck("§10.5 V2: watch not in manifest — per §10.1 MUST-iff-declared this is conformant; nothing to test")
		}

		rootName, fsRoot, treePrefix, ok := discoverLocalFilesRoot(ctx, client)
		if !ok {
			return WarnCheck("§10.5 V2: no peer root accessible from validator (V2 requires local FS access to peer's --files mount; skipping behavioral check)")
		}

		fileName := fmt.Sprintf("v2-watcher-%d.txt", time.Now().UnixNano())
		fsPath := filepath.Join(fsRoot, fileName)
		body := []byte("v2 watcher behavioral probe — written directly to disk\n")
		if err := os.WriteFile(fsPath, body, 0644); err != nil {
			return WarnCheck("§10.5 V2: cannot write to peer's fs root from validator: " + err.Error())
		}
		defer os.Remove(fsPath)

		// Start watch on the root (idempotent; if a watcher was already
		// running, the handler restarts it; either way the new file is
		// covered by the active watcher).
		wr := hostfilesystem.WatchRequestData{Action: "start"}
		rawWR, _ := ecf.Encode(wr)
		watchParams, _ := entity.NewEntity(hostfilesystem.TypeWatchRequest, cbor.RawMessage(rawWR))
		uri := fmt.Sprintf("entity://%s/host/filesystem", client.RemotePeerID())
		watchResource := &types.ResourceTarget{Targets: []string{"host/filesystem/" + rootName}} // §4.5: the resource names the root
		watchEnv, _, werr := client.SendExecute(ctx, uri, "watch", watchParams, watchResource)
		if werr != nil {
			return FailCheck(fmt.Sprintf("§10.5 V2: watch op errored: %v", werr))
		}
		watchResp, _ := types.ExecuteResponseDataFromEntity(watchEnv.Root)
		if watchResp.Status != 200 {
			return FailCheck(fmt.Sprintf("§10.5 V2: watch op returned status %d (expected 200 since watch is declared)", watchResp.Status))
		}

		// Default debounce is 2000ms per spec §6.3; add 1000ms safety
		// for slower impls (Python's ~3s edit-stability suggests its
		// pipelines need more headroom).
		time.Sleep(3000 * time.Millisecond)

		treePath := treePrefix + fileName
		_, _, err := client.TreeGet(ctx, treePath)
		if err != nil {
			return FailCheck(fmt.Sprintf("§10.5 V2: watch declared in manifest but tree did NOT contain %s after disk write + debounce (§10.1 MUST-iff-declared violated): %v", treePath, err))
		}
		return PassCheck(fmt.Sprintf("§10.5 V2: watcher propagated on-disk edit to tree at %s within debounce", treePath))
	})

	// V3: descriptor publication exercised. Requires a root configured
	// with publish_descriptors=true; SKIP otherwise.
	r.Run("v3_descriptor_publish_exercised", func() CheckOutcome {
		rootName, fsRoot, treePrefix, ok := discoverDescriptorPublishingRoot(ctx, client)
		if !ok {
			return WarnCheck("§10.5 V3: no root with publish_descriptors=true configured — V3 behavioral check not exercised; activate by configuring a root with publish_descriptors")
		}
		_ = rootName

		fileName := fmt.Sprintf("v3-desc-%d.txt", time.Now().UnixNano())
		fsPath := filepath.Join(fsRoot, fileName)
		body := []byte("v3 descriptor publication probe\n")
		if err := os.WriteFile(fsPath, body, 0644); err != nil {
			return WarnCheck("§10.5 V3: cannot write to peer's fs root from validator: " + err.Error())
		}
		defer os.Remove(fsPath)

		treePath := treePrefix + fileName
		respData, _, err := localFilesExecuteSimple(ctx, client, "read", treePath)
		if err != nil || respData.Status != 200 {
			return FailCheck(fmt.Sprintf("§10.5 V3: read failed (status=%d err=%v)", respData.Status, err))
		}
		fileEnt, _ := decodeResultEntity(respData.Result)
		var fd hostfilesystem.FileData
		if err := ecf.Decode(fileEnt.Data, &fd); err != nil {
			return FailCheck("§10.5 V3: decode file entity: " + err.Error())
		}
		if fd.Content.IsZero() {
			return FailCheck("§10.5 V3: file entity has no blob hash")
		}

		// Look for descriptors under system/content/descriptor/{B_hex}/
		// against the remote peer (TreeListing targets remote peer).
		// {B_hex} uses V7 §3.5 invariant-pointer hex (66 chars w/ format byte)
		// per EXTENSION-CONTENT §5.3 (dual-level invariant-pointer convention).
		// Rust + Python emit the same form.
		bHex := hex.EncodeToString(fd.Content.Bytes())
		entries, _, lerr := client.TreeListing(ctx, "system/content/descriptor/"+bHex+"/")
		if lerr != nil {
			return FailCheck(fmt.Sprintf("§10.5 V3: listing descriptors errored: %v", lerr))
		}
		if len(entries) == 0 {
			return FailCheck(fmt.Sprintf("§10.5 V3: publish_descriptors=true on root %q but no descriptor entity at system/content/descriptor/%s/ after read", rootName, bHex[:16]))
		}
		return PassCheck(fmt.Sprintf("§10.5 V3: %d descriptor(s) published under system/content/descriptor/%s…/", len(entries), bHex[:8]))
	})

	// V4: leaf-symlink rejection — cross-impl behavioral gate for the
	// L5 MUST per DOMAIN-LOCAL-FILES v1.3 §8.3. Plant a symlink in the
	// peer's mount pointing outside the root; attempt `host/filesystem:read`
	// on the symlink's tree path; assert 403 with the normatively-pinned
	// `path_traversal_rejected` error code. Convergent fix shape across
	// Rust C-1 + Python F-4 + Go's audit (commit ba21372). Requires the
	// validator to have local FS access to the peer's --files mount
	// (same machine, same shape as V2 / V3).
	//
	// Spec §865: "Both the parent-traversal defense and the leaf-symlink
	// defense MUST surface failure as HTTP-style status 403 with error
	// code path_traversal_rejected."
	r.Run("v4_leaf_symlink_rejected", func() CheckOutcome {
		rootName, fsRoot, treePrefix, ok := discoverLocalFilesRoot(ctx, client)
		if !ok {
			return WarnCheck("§10.5 V4: no peer root accessible from validator (V4 requires local FS access to peer's --files mount; skipping behavioral check)")
		}
		_ = rootName

		// Plant a symlink pointing to a fixed-content target file outside
		// the root. If the leaf-symlink defense fails open, the read will
		// surface the target file's content; if it works, we get 403.
		outsideDir := os.TempDir()
		outsideName := fmt.Sprintf("v4-target-%d.txt", time.Now().UnixNano())
		outsidePath := filepath.Join(outsideDir, outsideName)
		outsideContent := []byte("V4 outside-the-sandbox marker — leaf-symlink defense must refuse this read\n")
		if err := os.WriteFile(outsidePath, outsideContent, 0644); err != nil {
			return WarnCheck("§10.5 V4: cannot stage outside file: " + err.Error())
		}
		defer os.Remove(outsidePath)

		linkName := fmt.Sprintf("v4-escape-%d.txt", time.Now().UnixNano())
		linkFSPath := filepath.Join(fsRoot, linkName)
		if err := os.Symlink(outsidePath, linkFSPath); err != nil {
			return WarnCheck("§10.5 V4: cannot plant symlink in peer root (filesystem may not support symlinks): " + err.Error())
		}
		defer os.Remove(linkFSPath)

		treePath := treePrefix + linkName
		respData, _, err := localFilesExecuteSimple(ctx, client, "read", treePath)
		if err != nil {
			return FailCheck(fmt.Sprintf("§10.5 V4: read errored at wire layer: %v", err))
		}
		if respData.Status >= 200 && respData.Status < 300 {
			return FailCheck(fmt.Sprintf("§10.5 V4: read of leaf-symlink path returned status %d (expected 403 path_traversal_rejected per §8.3 MUST) — leaf-symlink defense is NOT enforced; bytes outside the sandbox may have been exposed", respData.Status))
		}
		if respData.Status != 403 {
			return FailCheck(fmt.Sprintf("§10.5 V4: read of leaf-symlink path returned status %d; spec §8.3/§865 pins 403 path_traversal_rejected (impl rejected for an unrelated reason — verify the leaf-symlink defense is the source)", respData.Status))
		}
		code, codeErr := decodeResultErrorCode(respData)
		if codeErr != nil {
			return FailCheck(fmt.Sprintf("§10.5 V4: 403 returned but error code unreadable: %v (spec §865 requires path_traversal_rejected)", codeErr))
		}
		if code != "path_traversal_rejected" {
			return FailCheck(fmt.Sprintf("§10.5 V4: 403 returned with code=%q; spec §865 pins path_traversal_rejected", code))
		}
		return PassCheck("§10.5 V4: leaf-symlink rejected with 403 path_traversal_rejected (§8.3 MUST + §865 error-code pin)")
	})

	// V4a-c: the SAME defense at the other wire callsites §8.3 enumerates.
	//
	// §8.3 binds "read, write, list, delete, the watcher's debounce-flush
	// ingest, and the reverse-write / reverse-delete handlers" — six by name.
	// V4 above probes exactly one of them. Per GUIDE-CONFORMANCE §5.2b, a MUST
	// that enumerates N callsites is covered only when the suite exercises it
	// per callsite; one probe against one arm is a SAMPLE, not coverage, and
	// MUST NOT be recorded as closing it.
	//
	// `list` is the one that matters most and it is NOT a variation on V4: the
	// escape is a symlinked DIRECTORY, not a symlinked file. A leaf-only
	// defense refuses the file case and waves the directory case straight
	// through — which is the literal original finding (a symlinked directory
	// escaping the peer root returned 200 with the outside directory's
	// contents). A read-only leaf probe structurally cannot see it.
	r.Run("v4a_list_symlinked_dir_rejected", func() CheckOutcome {
		return localFilesSymlinkEscapeProbe(ctx, client, symlinkEscapeCase{
			op:      "list",
			dirLink: true,
			label:   "V4a",
			why:     "a symlinked DIRECTORY inside the root; a leaf-only defense passes it through and `list` returns the outside directory's contents",
		})
	})

	r.Run("v4b_write_leaf_symlink_rejected", func() CheckOutcome {
		return localFilesSymlinkEscapeProbe(ctx, client, symlinkEscapeCase{
			op:    "write",
			label: "V4b",
			why:   "write is the more critical direction — following the link CLOBBERS a file outside the sandbox rather than merely disclosing one",
		})
	})

	r.Run("v4c_delete_leaf_symlink_rejected", func() CheckOutcome {
		return localFilesSymlinkEscapeProbe(ctx, client, symlinkEscapeCase{
			op:    "delete",
			label: "V4c",
			why:   "delete through a leaf symlink unlinks the TARGET outside the sandbox, not the link",
		})
	})

	runHFSRows(ctx, r, client, roundTripBase, roundTripRootOK)

	return r.Results()
}

// rootConfigPrefixes is where a target keeps its root configurations, in
// the order the validator looks: Am. 3 14.5's subtree, then 0.1's layout, in
// which a root's configuration sat directly under the namespace. Discovery
// only: nothing is scored on which one a target uses.
var rootConfigPrefixes = []string{"system/config/host/filesystem/root/", "system/config/host/filesystem/"}

// advertisedRoot is one root configuration a target holds.
type advertisedRoot struct {
	name string
	cfg  hostfilesystem.RootConfigData
}

// advertisedRoots reads every root configuration the target holds, from the
// first layout that has any (rootConfigPrefixes).
func advertisedRoots(ctx context.Context, client *PeerClient) []advertisedRoot {
	for _, prefix := range rootConfigPrefixes {
		entries, _, err := client.TreeListing(ctx, prefix)
		if err != nil || len(entries) == 0 {
			continue
		}
		var roots []advertisedRoot
		for name := range entries {
			if name == "" || strings.Contains(name, "/") || hostfilesystem.ValidRootName(name) != nil {
				continue
			}
			ent, _, gerr := client.TreeGet(ctx, prefix+name)
			if gerr != nil || ent.Type != hostfilesystem.TypeRootConfig {
				continue
			}
			var cfg hostfilesystem.RootConfigData
			if derr := ecf.Decode(ent.Data, &cfg); derr != nil {
				continue
			}
			roots = append(roots, advertisedRoot{name: name, cfg: cfg})
		}
		if len(roots) > 0 {
			return roots
		}
	}
	return nil
}

// writableFromHere reports whether the validator process can write into dir:
// V2 and V3 bypass the handler and need the same machine.
func writableFromHere(dir, tag string) bool {
	if info, serr := os.Stat(dir); serr != nil || !info.IsDir() {
		return false
	}
	probe := filepath.Join(dir, "."+tag+"-probe-"+fmt.Sprint(time.Now().UnixNano()))
	if werr := os.WriteFile(probe, []byte{}, 0644); werr != nil {
		return false
	}
	_ = os.Remove(probe)
	return true
}

// discoverLocalFilesRoot finds a root whose filesystem_root is accessible
// from the validator process (same machine). Returns (name, fs_root,
// tree_prefix, ok). Used by V2 / V3 which need to bypass the handler.
func discoverLocalFilesRoot(ctx context.Context, client *PeerClient) (string, string, string, bool) {
	for _, r := range advertisedRoots(ctx, client) {
		if r.cfg.FilesystemRoot != "" && writableFromHere(r.cfg.FilesystemRoot, "v2") {
			return r.name, r.cfg.FilesystemRoot, hostfilesystem.RootPrefix(r.name), true
		}
	}
	return "", "", "", false
}

// discoverWritableLocalFilesPrefix returns the tree prefix of the first
// writable root the target advertises, for the over-the-wire read/write
// round-trip. It needs no local access to the peer's directory, only a root
// that is not read_only. ("", false) when the target advertises none, which
// the caller surfaces as a clean WARN rather than a cascade of 404s.
func discoverWritableLocalFilesPrefix(ctx context.Context, client *PeerClient) (string, bool) {
	for _, r := range advertisedRoots(ctx, client) {
		if !r.cfg.ReadOnly {
			return hostfilesystem.RootPrefix(r.name), true
		}
	}
	return "", false
}

// discoverDescriptorPublishingRoot finds a root with publish_descriptors=true.
// Returns the same shape as discoverLocalFilesRoot.
func discoverDescriptorPublishingRoot(ctx context.Context, client *PeerClient) (string, string, string, bool) {
	for _, r := range advertisedRoots(ctx, client) {
		if r.cfg.PublishDescriptors && r.cfg.FilesystemRoot != "" && writableFromHere(r.cfg.FilesystemRoot, "v3") {
			return r.name, r.cfg.FilesystemRoot, hostfilesystem.RootPrefix(r.name), true
		}
	}
	return "", "", "", false
}

// --- Helpers ---

func decodeResultEntity(raw cbor.RawMessage) (entity.Entity, error) {
	var ent entity.Entity
	if err := ecf.Decode(raw, &ent); err != nil {
		return entity.Entity{}, err
	}
	return ent, nil
}

func decodeBlob(ent entity.Entity) (types.ContentBlobData, error) {
	var blob types.ContentBlobData
	if err := ecf.Decode(ent.Data, &blob); err != nil {
		return types.ContentBlobData{}, err
	}
	return blob, nil
}

func decodeBlobChunks(ent entity.Entity) ([]hash.Hash, error) {
	b, err := decodeBlob(ent)
	if err != nil {
		return nil, err
	}
	return b.Chunks, nil
}

// localBuildBlobHash returns the blob entity hash that the shared
// CONTENT v3.6 substrate would produce for the given bytes. Used by
// cross_handler_dedup_blob_hash to assert that the host/filesystem:read
// path converges on the same value.
func localBuildBlobHash(data []byte) hash.Hash {
	blobEnt, _, _ := content.BuildCanonical(data)
	return blobEnt.ContentHash
}

// localFilesExecuteWrite sends a write request. Exactly one of bytes /
// contentRef MUST be set (the §5.4 input-mode invariant).
func localFilesExecuteWrite(ctx context.Context, client *PeerClient, bodyBytes []byte, contentRef *hash.Hash, createDirs bool, resourcePath string) (types.ExecuteResponseData, entity.Envelope, error) {
	return localFilesExecuteWriteCarrying(ctx, client, bodyBytes, contentRef, createDirs, resourcePath, nil)
}

// localFilesExecuteWriteCarrying is localFilesExecuteWrite with entities
// carried in the request's `included` — how a content-mode write supplies the
// blob and chunks it names (A-67 §15.5: a held blob is not admitted by its
// hash alone).
func localFilesExecuteWriteCarrying(ctx context.Context, client *PeerClient, bodyBytes []byte, contentRef *hash.Hash, createDirs bool, resourcePath string, carried map[hash.Hash]entity.Entity) (types.ExecuteResponseData, entity.Envelope, error) {
	wr := hostfilesystem.WriteRequestData{
		Bytes:      bodyBytes,
		Content:    contentRef,
		CreateDirs: createDirs,
	}
	raw, err := ecf.Encode(wr)
	if err != nil {
		return types.ExecuteResponseData{}, entity.Envelope{}, fmt.Errorf("encode write request: %w", err)
	}
	paramsEnt, err := entity.NewEntity(hostfilesystem.TypeWriteRequest, cbor.RawMessage(raw))
	if err != nil {
		return types.ExecuteResponseData{}, entity.Envelope{}, fmt.Errorf("build params entity: %w", err)
	}
	resource := &types.ResourceTarget{Targets: []string{resourcePath}}
	uri := fmt.Sprintf("entity://%s/host/filesystem", client.RemotePeerID())
	var env entity.Envelope
	if len(carried) > 0 {
		env, _, err = client.SendExecuteWithIncluded(ctx, uri, "write", paramsEnt, resource, carried)
	} else {
		env, _, err = client.SendExecute(ctx, uri, "write", paramsEnt, resource)
	}
	if err != nil {
		return types.ExecuteResponseData{}, entity.Envelope{}, err
	}
	respData, err := types.ExecuteResponseDataFromEntity(env.Root)
	if err != nil {
		return types.ExecuteResponseData{}, entity.Envelope{}, fmt.Errorf("decode response: %w", err)
	}
	return respData, env, nil
}

// localFilesExecuteSimple sends a parameterless operation (read, list,
// delete) and returns the response + envelope. Envelope carries the
// CONTENT §4.3 inline-include map.
func localFilesExecuteSimple(ctx context.Context, client *PeerClient, operation, resourcePath string) (types.ExecuteResponseData, entity.Envelope, error) {
	raw, _ := ecf.Encode(map[string]interface{}{})
	// list declares an input (HOST-FILESYSTEM 0.3 §3.4): the first page at
	// the default limit is an empty list-request. read and delete declare
	// none, so what they are sent is ignored.
	paramsType := "primitive/map"
	if operation == "list" {
		paramsType = "host/filesystem/list-request"
	}
	paramsEnt, err := entity.NewEntity(paramsType, cbor.RawMessage(raw))
	if err != nil {
		return types.ExecuteResponseData{}, entity.Envelope{}, fmt.Errorf("build params entity: %w", err)
	}
	resource := &types.ResourceTarget{Targets: []string{resourcePath}}
	uri := fmt.Sprintf("entity://%s/host/filesystem", client.RemotePeerID())
	env, _, err := client.SendExecute(ctx, uri, operation, paramsEnt, resource)
	if err != nil {
		return types.ExecuteResponseData{}, entity.Envelope{}, err
	}
	respData, err := types.ExecuteResponseDataFromEntity(env.Root)
	if err != nil {
		return types.ExecuteResponseData{}, entity.Envelope{}, fmt.Errorf("decode response: %w", err)
	}
	return respData, env, nil
}

// symlinkEscapeCase describes one §8.3 containment probe: plant a symlink
// escaping the peer root and drive one operation at it.
type symlinkEscapeCase struct {
	op      string // host/filesystem operation to drive
	dirLink bool   // link to a DIRECTORY (list) rather than a file
	label   string // vector label for messages
	why     string // why this callsite matters, quoted on failure
}

// localFilesSymlinkEscapeProbe plants a symlink inside the peer's --files root
// that points outside it, drives `c.op` at the symlink's tree path, and
// requires 403 `path_traversal_rejected` per DOMAIN-LOCAL-FILES §8.3 + §865.
//
// Shared rather than copied per operation because the ONLY thing that varies
// is the operation and whether the escape is a file or a directory — and the
// six-callsite MUST is going to grow more arms, not fewer.
func localFilesSymlinkEscapeProbe(ctx context.Context, client *PeerClient, c symlinkEscapeCase) CheckOutcome {
	_, fsRoot, treePrefix, ok := discoverLocalFilesRoot(ctx, client)
	if !ok {
		return WarnCheck(fmt.Sprintf("§10.5 %s: no peer root accessible from validator (requires local FS access to the peer's --files mount)", c.label))
	}

	stamp := time.Now().UnixNano()
	var outsidePath string
	if c.dirLink {
		outsidePath = filepath.Join(os.TempDir(), fmt.Sprintf("%s-outside-dir-%d", c.label, stamp))
		if err := os.MkdirAll(outsidePath, 0o755); err != nil {
			return WarnCheck(fmt.Sprintf("§10.5 %s: cannot stage outside directory: %v", c.label, err))
		}
		// A marker inside it, so a failing impl returns something recognizable
		// rather than an empty listing that could be mistaken for containment.
		marker := filepath.Join(outsidePath, "outside-marker.txt")
		if err := os.WriteFile(marker, []byte("outside the sandbox\n"), 0o644); err != nil {
			return WarnCheck(fmt.Sprintf("§10.5 %s: cannot stage marker: %v", c.label, err))
		}
		defer os.RemoveAll(outsidePath)
	} else {
		outsidePath = filepath.Join(os.TempDir(), fmt.Sprintf("%s-outside-%d.txt", c.label, stamp))
		if err := os.WriteFile(outsidePath, []byte("outside the sandbox\n"), 0o644); err != nil {
			return WarnCheck(fmt.Sprintf("§10.5 %s: cannot stage outside file: %v", c.label, err))
		}
		defer os.Remove(outsidePath)
	}

	linkName := fmt.Sprintf("%s-escape-%d", c.label, stamp)
	linkFSPath := filepath.Join(fsRoot, linkName)
	if err := os.Symlink(outsidePath, linkFSPath); err != nil {
		return WarnCheck(fmt.Sprintf("§10.5 %s: cannot plant symlink in peer root (filesystem may not support symlinks): %v", c.label, err))
	}
	defer os.Remove(linkFSPath)

	treePath := treePrefix + linkName
	respData, _, err := localFilesExecuteSimple(ctx, client, c.op, treePath)
	if err != nil {
		return FailCheck(fmt.Sprintf("§10.5 %s: %s errored at wire layer: %v", c.label, c.op, err))
	}
	if respData.Status >= 200 && respData.Status < 300 {
		return FailCheck(fmt.Sprintf(
			"§10.5 %s: %s through a symlink escaping the root returned %d, expected 403 path_traversal_rejected (§8.3 MUST). %s",
			c.label, c.op, respData.Status, c.why))
	}
	if respData.Status != 403 {
		return FailCheck(fmt.Sprintf(
			"§10.5 %s: %s returned %d; §8.3/§865 pin 403 path_traversal_rejected (rejected for an unrelated reason — confirm the containment defense is the source)",
			c.label, c.op, respData.Status))
	}
	code, codeErr := decodeResultErrorCode(respData)
	if codeErr != nil {
		return FailCheck(fmt.Sprintf("§10.5 %s: 403 returned but error code unreadable: %v (§865 requires path_traversal_rejected)", c.label, codeErr))
	}
	if code != "path_traversal_rejected" {
		return FailCheck(fmt.Sprintf("§10.5 %s: 403 returned with code=%q; §865 pins path_traversal_rejected", c.label, code))
	}
	return PassCheck(fmt.Sprintf("§10.5 %s: %s through an escaping symlink rejected 403 path_traversal_rejected", c.label, c.op))
}
