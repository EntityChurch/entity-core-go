package validate

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/content"
	"go.entitychurch.org/entity-core-go/ext/content/chunker"

	"github.com/fxamacker/cbor/v2"
)

const catContent = "content"

// runContent validates an EXTENSION-CONTENT v3.6 implementation. Covers:
//
//   - §6.1 handler manifest
//   - §2 entity types (blob, chunk, descriptor)
//   - §6.2/§6.3 path_required MUST (v3.4 → v3.5 behavior reversal)
//   - §4.3 64 KiB inline-include boundary (in-process)
//   - §3.6.1 FastCDC gear-table first-16 against SHA-256("FastCDC"||i)[0:8]
//   - §3.6.2 parameter derivation pin at 4 MiB target
//   - §3.6.3 FastCDC boundary determinism
//   - §3.6.5 edit-stability vector (1-byte insertion) — load-bearing
//   - §3.7 ECF byte-equality for blob / chunk entities
//   - §2.4 descriptor presence rule
//   - §5.3 descriptor integrity check (path↔body mismatch rejected)
//
// The path_required checks drive the peer over the wire. The chunker /
// descriptor checks exercise the in-process library against the spec —
// the §3.7 Conformance gate is on algorithm output, not a wire op.
func runContent(ctx context.Context, client *PeerClient) []CheckResult {
	r := NewCheckRunner(catContent)

	// --- Declare checks ---

	r.Declare("handler_manifest", "CONTENT §6.1")
	r.Declare("handler_op_get", "CONTENT §6.2 / §11.3")
	r.Declare("handler_op_ingest", "CONTENT §6.3 / §11.3")

	r.Declare("type_blob", "CONTENT §2.1 / §11.1 MUST")
	r.Declare("type_chunk", "CONTENT §2.2 / §11.1 MUST")
	r.Declare("type_descriptor", "CONTENT §2.4 (v3.5 A1)")

	r.Declare("get_path_required", "CONTENT §6.2 MUST (v3.4 → v3.5 reversal)")
	r.Declare("ingest_path_required", "CONTENT §6.3 MUST (v3.4 → v3.5 reversal)")

	// FastCDC derivation/determinism/edit-stability and ECF byte-equality
	// are Go-library self-tests (they exercise this repo's chunker/encoder,
	// not the peer); they moved to content_fastcdc_selftest_test.go per the
	// validate-peer audit. Cross-impl FastCDC conformance belongs in the
	// offline corpus / an over-the-wire ingest check (GUIDE-CONFORMANCE §8).

	r.Declare("inline_include_at_threshold", "CONTENT §4.3 — inline-include at total_size = 65,536")
	r.Declare("inline_include_above_threshold", "CONTENT §4.3 — no inline-include at total_size = 65,537")

	r.Declare("descriptor_presence_rule", "CONTENT §2.4 presence rule MUST")
	r.Declare("descriptor_integrity_check", "CONTENT §5.3 integrity check MUST")

	// The frame-budget proposal (PROPOSAL-A-RESPONSE-THAT-STOPS-AT-THE-FRAME-
	// BUDGET-DEFERS-THE-REST-AND-MISSING-STAYS-TERMINAL DRAFT 2 §6). DEFER-CONTENT
	// replaces frame-limit-respected's "the rest in missing". DEFER-PROGRESS and
	// DEFER-TOO-LARGE need an entity alone over the budget, which no frame can
	// carry to a peer at the default 16 MiB; they are driven in-process until a
	// peer's budget can be configured for a check set.
	r.Declare("defer-content", "CONTENT §6.2 / frame-budget proposal DRAFT 2 D-1, D-4 MUST — what does not fit is deferred, and re-asking for it completes the set")
	r.Declare("defer-terminal", "CONTENT §6.2 / frame-budget proposal DRAFT 2 D-1 MUST — a hash the responder does not hold is missing, never deferred, at every budget")

	// --- Step 1: Handler manifest + advertised ops ---

	r.Run("handler_manifest", func() CheckOutcome {
		ent, _, err := client.TreeGet(ctx, "system/handler/system/content")
		if err != nil {
			if isHandlerAbsent(err) {
				return SkipCheck("system/content handler not present — EXTENSION-CONTENT is optional; absence is conformant (S1)")
			}
			return FailCheck("system/content handler manifest not present: " + err.Error())
		}
		r.Store("content_handler_manifest", ent)
		return PassCheck(fmt.Sprintf("system/content handler manifest at system/handler/system/content (type: %s)", ent.Type))
	})

	r.Run("handler_op_get", func() CheckOutcome {
		if out, ok := r.Require("handler_manifest"); !ok {
			return out
		}
		ent := r.Load("content_handler_manifest").(entity.Entity)
		iface, err := types.HandlerInterfaceDataFromEntity(ent)
		if err != nil {
			return FailCheck("could not decode content handler manifest: " + err.Error())
		}
		if _, ok := iface.Operations["get"]; !ok {
			return FailCheck("system/content handler missing op get (§6.2)")
		}
		return PassCheck("system/content:get advertised")
	})

	r.Run("handler_op_ingest", func() CheckOutcome {
		if out, ok := r.Require("handler_manifest"); !ok {
			return out
		}
		ent := r.Load("content_handler_manifest").(entity.Entity)
		iface, err := types.HandlerInterfaceDataFromEntity(ent)
		if err != nil {
			return FailCheck("could not decode content handler manifest: " + err.Error())
		}
		if _, ok := iface.Operations["ingest"]; !ok {
			return WarnCheck("system/content handler missing op ingest (§6.3 SHOULD when installed; conformant if absent)")
		}
		return PassCheck("system/content:ingest advertised")
	})

	// --- Step 2: Entity types registered ---

	r.Run("type_blob", func() CheckOutcome {
		_, _, err := client.TreeGet(ctx, "system/type/system/content/blob")
		if err != nil {
			return FailCheck("system/content/blob type not registered: " + err.Error())
		}
		return PassCheck("system/content/blob registered")
	})
	r.Run("type_chunk", func() CheckOutcome {
		_, _, err := client.TreeGet(ctx, "system/type/system/content/chunk")
		if err != nil {
			return FailCheck("system/content/chunk type not registered: " + err.Error())
		}
		return PassCheck("system/content/chunk registered")
	})
	r.Run("type_descriptor", func() CheckOutcome {
		_, _, err := client.TreeGet(ctx, "system/type/system/content/descriptor")
		if err != nil {
			return FailCheck("system/content/descriptor type not registered (v3.5 A1): " + err.Error())
		}
		return PassCheck("system/content/descriptor registered")
	})

	// --- Step 3: path_required MUSTs (v3.4 → v3.5 behavior reversal) ---

	contentURI := fmt.Sprintf("entity://%s/system/content", client.RemotePeerID())

	r.Run("get_path_required", func() CheckOutcome {
		dummyHash, _ := hash.FromBytes(append([]byte{hash.AlgorithmSHA256}, make([]byte, 32)...))
		getReq, err := (types.ContentGetRequestData{Hashes: []hash.Hash{dummyHash}}).ToEntity()
		if err != nil {
			return SkipCheck("encode get-request: " + err.Error())
		}
		env, _, err := client.SendExecute(ctx, contentURI, "get", getReq, nil)
		if err != nil {
			return FailCheck("SendExecute get (no resource): " + err.Error())
		}
		respData, err := types.ExecuteResponseDataFromEntity(env.Root)
		if err != nil {
			return FailCheck("decode response: " + err.Error())
		}
		if respData.Status == 200 {
			return FailCheck("system/content:get accepted no-resource EXECUTE (§6.2 MUST: path_required)")
		}
		var resultEntity entity.Entity
		if err := ecf.Decode(respData.Result, &resultEntity); err != nil {
			return FailCheck("decode result entity: " + err.Error())
		}
		errData, err := types.ErrorDataFromEntity(resultEntity)
		if err != nil {
			return FailCheck("decode error: " + err.Error())
		}
		if errData.Code != "path_required" {
			return FailCheck(fmt.Sprintf("error code = %q, want path_required (§6.2 MUST)", errData.Code))
		}
		return PassCheck("system/content:get returns path_required when resource absent")
	})

	r.Run("ingest_path_required", func() CheckOutcome {
		target, err := entity.NewEntity("test/marker", cbor.RawMessage{0xa0})
		if err != nil {
			return SkipCheck("encode marker: " + err.Error())
		}
		targetBytes, err := ecf.Encode(target)
		if err != nil {
			return SkipCheck("encode target: " + err.Error())
		}
		targetRaw := cbor.RawMessage(targetBytes)
		ingestReq, err := (types.ContentIngestRequestData{Entity: &targetRaw}).ToEntity()
		if err != nil {
			return SkipCheck("encode ingest-request: " + err.Error())
		}
		env, _, err := client.SendExecute(ctx, contentURI, "ingest", ingestReq, nil)
		if err != nil {
			return FailCheck("SendExecute ingest (no resource): " + err.Error())
		}
		respData, err := types.ExecuteResponseDataFromEntity(env.Root)
		if err != nil {
			return FailCheck("decode response: " + err.Error())
		}
		if respData.Status == 200 {
			return FailCheck("system/content:ingest accepted no-resource EXECUTE (§6.3 MUST: path_required)")
		}
		var resultEntity entity.Entity
		if err := ecf.Decode(respData.Result, &resultEntity); err != nil {
			return FailCheck("decode result entity: " + err.Error())
		}
		errData, err := types.ErrorDataFromEntity(resultEntity)
		if err != nil {
			return FailCheck("decode error: " + err.Error())
		}
		if errData.Code != "path_required" {
			return FailCheck(fmt.Sprintf("error code = %q, want path_required (§6.3 MUST)", errData.Code))
		}
		return PassCheck("system/content:ingest returns path_required when resource absent")
	})

	// --- Step 6: Inline-include boundary (in-process — exercises the
	// real handler with an in-memory store). ---

	r.Run("inline_include_at_threshold", func() CheckOutcome {
		_, includedCount := exerciseInlineInclude(types.MinChunkSize)
		if includedCount != 2 {
			return FailCheck(fmt.Sprintf("inline-include at total_size=65,536: included=%d, want 2 (blob + chunk)", includedCount))
		}
		return PassCheck("inline-include activates at total_size = 65,536 (§4.3)")
	})

	r.Run("inline_include_above_threshold", func() CheckOutcome {
		_, includedCount := exerciseInlineInclude(types.MinChunkSize + 1)
		if includedCount != 1 {
			return FailCheck(fmt.Sprintf("inline-include at total_size=65,537: included=%d, want 1 (blob only)", includedCount))
		}
		return PassCheck("inline-include does not activate at total_size = 65,537 (§4.3 boundary)")
	})

	// --- Step 7: Descriptor presence rule + integrity check ---

	r.Run("descriptor_presence_rule", func() CheckOutcome {
		blobHash, _ := hash.FromBytes(append([]byte{hash.AlgorithmSHA256}, makeDigest(0xAA)...))
		empty := types.ContentDescriptorData{Content: blobHash}
		if err := content.ValidateDescriptor(empty, blobHash); !errors.Is(err, content.ErrDescriptorPresence) {
			return FailCheck(fmt.Sprintf("ValidateDescriptor with no media_type/type_ref: err = %v, want ErrDescriptorPresence", err))
		}
		mt := "application/json"
		ok := types.ContentDescriptorData{Content: blobHash, MediaType: &mt}
		if err := content.ValidateDescriptor(ok, blobHash); err != nil {
			return FailCheck("descriptor with media_type rejected unexpectedly: " + err.Error())
		}
		return PassCheck("descriptor presence rule: rejected when both media_type and type_ref absent (§2.4 MUST)")
	})

	r.Run("defer-content", func() CheckOutcome {
		// Frame-budget proposal DRAFT 2 D-1: when the ideal response
		// would exceed the connection's configured frame budget, the
		// responder includes what fits (in request order) and lists each
		// remaining servable hash in `deferred`, never `missing`; the
		// caller asks again for `deferred` (D-4) and the set completes.
		// Two hashes no peer holds ride the same request, one first and
		// one last (past the overflow): defer-terminal judges them.
		//
		// Strategy: ingest a large chunk (1 MiB) into the peer many
		// times by writing distinct large blobs through local/files,
		// collect their content hashes, then issue a single
		// system/content:get request asking for all of them at once.
		// At 1 MiB per chunk + 24+ chunks, the response would exceed
		// the 16 MiB default budget; a conformant peer chunks the
		// response, leaving a non-empty `missing` while `found` is a
		// strict subset; a retry with `missing` resolves to closure.
		// Seed through system/content:ingest into the namespace the
		// mega-get names, so every chunk is bound at
		// system/content/{hex(H)} (§6.4.2). A get admits only a hash
		// bound under its namespace (A-67 / core -L: a hash the caller
		// names is authority to nothing), so chunks written through
		// local/files are, correctly, `missing` from system/content:get
		// and cannot seed this check. Each envelope (~4 MiB: one blob,
		// four 1 MiB chunks) fits one 16 MiB frame; twelve of them put
		// ~48 MiB of chunks behind one request.
		const fileCount = 12
		const fileSize = 4*1024*1024 + 31
		const chunkLen = 1024 * 1024
		contentURI := fmt.Sprintf("entity://%s/system/content", client.RemotePeerID())
		nsTarget := &types.ResourceTarget{Targets: []string{"system/content"}}
		allChunks := make([]hash.Hash, 0, fileCount*8)
		for i := 0; i < fileCount; i++ {
			body := make([]byte, fileSize)
			for j := range body {
				// j>>16 makes every 64 KiB block, and so every fixed
				// 1 MiB chunk, distinct: without it the chunks of one
				// file repeat and dedup below the budget.
				body[j] = byte(i ^ (j >> 8) ^ (j >> 16) ^ (j & 0xFF))
			}
			var ranges []chunker.ChunkRange
			for off := uint64(0); off < fileSize; off += chunkLen {
				end := off + chunkLen
				if end > fileSize {
					end = fileSize
				}
				ranges = append(ranges, chunker.ChunkRange{Start: off, End: end})
			}
			blobEnt, chunkEnts, err := content.BuildBlob(body, ranges, types.ChunkingFixed, chunkLen)
			if err != nil {
				return FailCheck(fmt.Sprintf("build seed blob %d: %v", i, err))
			}
			inc := make(map[hash.Hash]entity.Entity, len(chunkEnts))
			var blob types.ContentBlobData
			if derr := ecf.Decode(blobEnt.Data, &blob); derr != nil {
				return FailCheck("decode seed blob: " + derr.Error())
			}
			for k, c := range chunkEnts {
				inc[blob.Chunks[k]] = c
			}
			envBytes, err := ecf.Encode(entity.NewEnvelope(blobEnt, inc))
			if err != nil {
				return FailCheck("encode seed envelope: " + err.Error())
			}
			envRaw := cbor.RawMessage(envBytes)
			ingestReq, err := (types.ContentIngestRequestData{Envelope: &envRaw}).ToEntity()
			if err != nil {
				return FailCheck("encode ingest-request: " + err.Error())
			}
			ingEnv, _, err := client.SendExecute(ctx, contentURI, "ingest", ingestReq, nsTarget)
			if err != nil {
				return SkipCheck(fmt.Sprintf("seed ingest %d failed: %v", i, err))
			}
			ingResp, err := types.ExecuteResponseDataFromEntity(ingEnv.Root)
			if err != nil || ingResp.Status != 200 {
				return SkipCheck(fmt.Sprintf("seed ingest %d failed: status=%d err=%v", i, ingResp.Status, err))
			}
			allChunks = append(allChunks, blob.Chunks...)
		}
		if len(allChunks) < 16 {
			return SkipCheck(fmt.Sprintf("only %d chunks accumulated — bump fileCount/fileSize to exceed 16 MiB budget", len(allChunks)))
		}

		// One mega-request for ALL chunks at once (~48 MiB behind a
		// 16 MiB budget), bracketed by two hashes the peer cannot hold.
		absentFirst, _ := hash.FromBytes(append([]byte{hash.AlgorithmSHA256}, makeDigest(0xD1)...))
		absentLast, _ := hash.FromBytes(append([]byte{hash.AlgorithmSHA256}, makeDigest(0xD2)...))
		request := append(append([]hash.Hash{absentFirst}, allChunks...), absentLast)
		getResp, err := contentGetOnce(ctx, client, contentURI, request)
		if err != nil {
			return FailCheck("mega-get: " + err.Error())
		}
		r.Store("defer_content_resp", getResp)
		r.Store("defer_content_absent", []hash.Hash{absentFirst, absentLast})

		held := make(map[hash.Hash]bool, len(allChunks))
		for _, c := range allChunks {
			held[c] = true
		}
		seen := make(map[hash.Hash]int, len(request))
		for _, l := range [][]hash.Hash{getResp.Found, getResp.Missing, getResp.Deferred} {
			for _, h := range l {
				seen[h]++
			}
		}
		for _, h := range request {
			if seen[h] != 1 {
				return FailCheck(fmt.Sprintf("D-1: requested hash %s appears in %d of found/missing/deferred, want exactly 1", h, seen[h]))
			}
		}
		for _, h := range getResp.Missing {
			if held[h] {
				return FailCheck(fmt.Sprintf("D-1: held chunk %s is in `missing`; what did not fit belongs in `deferred` (found=%d missing=%d deferred=%d of %d)",
					h, len(getResp.Found), len(getResp.Missing), len(getResp.Deferred), len(allChunks)))
			}
		}
		if len(getResp.Deferred) == 0 {
			return FailCheck(fmt.Sprintf("D-1: no `deferred` when the request exceeds the budget (found=%d of %d chunks): the peer sent everything in one response, or none", len(getResp.Found), len(allChunks)))
		}
		if len(getResp.Found) == 0 {
			return FailCheck("D-2: the response included none of the held chunks: no progress")
		}

		// D-4: re-ask for `deferred` until the set is whole. Each round must
		// make progress, so the loop is bounded by the chunk count. Only held
		// chunks count: an absent hash wrongly deferred is defer-terminal's.
		got := 0
		for _, h := range getResp.Found {
			if held[h] {
				got++
			}
		}
		pending := getResp.Deferred
		for round := 1; len(pending) > 0; round++ {
			if round > len(allChunks) {
				return FailCheck("D-4: re-asking for `deferred` did not finish")
			}
			rr, err := contentGetOnce(ctx, client, contentURI, pending)
			if err != nil {
				return FailCheck(fmt.Sprintf("re-ask round %d: %v", round, err))
			}
			if len(rr.Found) == 0 {
				return FailCheck(fmt.Sprintf("D-2: re-ask round %d for %d deferred chunks returned none", round, len(pending)))
			}
			for _, h := range rr.Missing {
				if held[h] {
					return FailCheck(fmt.Sprintf("D-1: re-ask round %d put held chunk %s in `missing`", round, h))
				}
			}
			for _, h := range rr.Found {
				if held[h] {
					got++
				}
			}
			pending = rr.Deferred
		}
		if got != len(allChunks) {
			return FailCheck(fmt.Sprintf("D-4: re-asking completed %d of %d chunks", got, len(allChunks)))
		}
		return PassCheck(fmt.Sprintf("D-1/D-4: first response found=%d deferred=%d of %d held chunks, none in missing; re-asking for deferred completed the set",
			len(getResp.Found), len(getResp.Deferred), len(allChunks)))
	})

	r.Run("defer-terminal", func() CheckOutcome {
		resp, ok := r.Load("defer_content_resp").(types.ContentGetResponseData)
		absent, _ := r.Load("defer_content_absent").([]hash.Hash)
		if !ok || len(absent) != 2 {
			return FailCheck("defer-content sent no mega-get to judge (see its outcome)")
		}
		in := func(l []hash.Hash, h hash.Hash) bool {
			for _, x := range l {
				if x == h {
					return true
				}
			}
			return false
		}
		for i, h := range absent {
			where := [2]string{"first", "last, past the overflow"}[i]
			if in(resp.Deferred, h) || in(resp.Found, h) || !in(resp.Missing, h) {
				return FailCheck(fmt.Sprintf("D-1: a hash the peer does not hold (requested %s) must be in `missing`, never `deferred`", where))
			}
			if in(resp.TooLarge, h) {
				return FailCheck(fmt.Sprintf("D-5: a hash the peer does not hold (requested %s) is not `too_large`", where))
			}
		}
		return PassCheck("D-1: two hashes the peer does not hold, one requested first and one past the budget, are both in `missing`")
	})

	r.Run("descriptor_integrity_check", func() CheckOutcome {
		anchorA, _ := hash.FromBytes(append([]byte{hash.AlgorithmSHA256}, makeDigest(0x11)...))
		anchorB, _ := hash.FromBytes(append([]byte{hash.AlgorithmSHA256}, makeDigest(0x22)...))
		mt := "image/png"
		desc := types.ContentDescriptorData{Content: anchorA, MediaType: &mt}
		if err := content.ValidateDescriptor(desc, anchorA); err != nil {
			return FailCheck("matching anchor rejected: " + err.Error())
		}
		if err := content.ValidateDescriptor(desc, anchorB); !errors.Is(err, content.ErrDescriptorIntegrity) {
			return FailCheck(fmt.Sprintf("mismatched anchor: err = %v, want ErrDescriptorIntegrity", err))
		}
		return PassCheck("descriptor integrity check: body↔path anchor mismatch rejected (§5.3 MUST)")
	})

	return r.Results()
}

// --- Helpers ---

// contentGetOnce sends one system/content:get for hashes and decodes its
// content-response.
func contentGetOnce(ctx context.Context, client *PeerClient, contentURI string, hashes []hash.Hash) (types.ContentGetResponseData, error) {
	req, err := types.ContentGetRequestData{Hashes: hashes}.ToEntity()
	if err != nil {
		return types.ContentGetResponseData{}, fmt.Errorf("encode get request: %w", err)
	}
	env, _, err := client.SendExecute(ctx, contentURI, "get", req, &types.ResourceTarget{Targets: []string{"system/content"}})
	if err != nil {
		return types.ContentGetResponseData{}, err
	}
	er, err := types.ExecuteResponseDataFromEntity(env.Root)
	if err != nil {
		return types.ContentGetResponseData{}, fmt.Errorf("decode response: %w", err)
	}
	if er.Status != 200 {
		return types.ContentGetResponseData{}, fmt.Errorf("status %d (expected 200)", er.Status)
	}
	var res entity.Entity
	if err := ecf.Decode(er.Result, &res); err != nil {
		return types.ContentGetResponseData{}, fmt.Errorf("decode result entity: %w", err)
	}
	var out types.ContentGetResponseData
	if err := ecf.Decode(res.Data, &out); err != nil {
		return types.ContentGetResponseData{}, fmt.Errorf("decode content-response: %w", err)
	}
	return out, nil
}

func makeDigest(filler byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = filler
	}
	return out
}

// exerciseInlineInclude drives the §4.3 boundary in-process: builds a
// chunk + blob of the given total_size, stores them in a fresh memory
// store, then invokes content.NewHandler().Handle("get", ...) with a
// resource present. Returns the response status and the included-map
// size (blob alone = 1; blob + chunk inlined = 2).
func exerciseInlineInclude(totalSize uint64) (uint, int) {
	cs := store.NewMemoryContentStore()
	raw := store.NewMemoryLocationIndex()
	kp, _ := crypto.Generate()
	nsLI := store.NewNamespacedIndex(raw, string(kp.PeerID()))

	payload := make([]byte, totalSize)
	chunkEnt, err := types.ContentChunkData{Payload: payload}.ToEntity()
	if err != nil {
		return 0, -1
	}
	chunkHash, _ := cs.Put(chunkEnt)
	blobEnt, err := types.ContentBlobData{
		TotalSize: totalSize,
		ChunkSize: totalSize,
		Chunking:  types.ChunkingFixed,
		Chunks:    []hash.Hash{chunkHash},
	}.ToEntity()
	if err != nil {
		return 0, -1
	}
	blobHash, _ := cs.Put(blobEnt)
	// Bound under the namespace as ingest binds them (§6.4.2): get admits
	// only a hash bound at {namespace}/{hex(H)} (A-67 / core -L).
	for _, h := range []hash.Hash{chunkHash, blobHash} {
		if err := nsLI.Set("system/content/"+hex.EncodeToString(h.Bytes()), h); err != nil {
			return 0, -1
		}
	}

	getReq, err := types.ContentGetRequestData{Hashes: []hash.Hash{blobHash}}.ToEntity()
	if err != nil {
		return 0, -1
	}
	h := content.NewHandler()
	req := buildContentRequest(cs, nsLI, kp.PeerID(), "get", getReq)
	resp, err := h.Handle(context.Background(), req)
	if err != nil {
		return 0, -1
	}
	return resp.Status, len(resp.Included)
}

// buildContentRequest mints a handler.Request with a fully populated
// HandlerContext (resource present, store and index wired).
func buildContentRequest(cs store.ContentStore, idx store.LocationIndex, peerID crypto.PeerID, op string, params entity.Entity) *handler.Request {
	return &handler.Request{
		Operation: op,
		Params:    params,
		Context: &handler.HandlerContext{
			// An in-process read of go's own content library over a fresh
			// store, with no principal: the peer's own act (core -C Am. 1).
			Origin:         handler.OriginPeer,
			Store:          cs,
			LocationIndex:  idx,
			LocalPeerID:    peerID,
			HandlerPattern: "system/content",
			Resource:       &types.ResourceTarget{Targets: []string{"system/content"}},
		},
	}
}
