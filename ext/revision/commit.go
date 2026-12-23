package revision

import (
	"context"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// handleCommit implements the commit operation per EXTENSION-REVISION v2.1 §4.4.1.
// Creates a structural version entry with trie root and sorted parents.
func (h *Handler) handleCommit(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if resp := checkContext(hctx); resp != nil {
		return resp, nil
	}

	var params types.RevisionCommitParamsData
	if len(req.Params.Data) > 0 {
		if err := ecf.Decode(req.Params.Data, &params); err != nil {
			resp, _ := handler.NewErrorResponse(400, "invalid_params", "could not decode commit params")
			return resp, nil
		}
	}

	if params.Prefix == "" {
		resp, _ := handler.NewErrorResponse(400, "invalid_params", "prefix is required")
		return resp, nil
	}

	params.Prefix = resolvePrefix(params.Prefix, string(hctx.LocalPeerID))
	ph := PrefixHash(params.Prefix)

	if resp := hctx.CheckCallerPath("commit", params.Prefix); resp != nil {
		return resp, nil
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	// H-11 item 3: an apply left unfinished at this prefix completes first,
	// so this operation neither records nor moves from a half-applied tree.
	if resp := h.completePendingApply(hctx, params.Prefix); resp != nil {
		return resp, nil
	}

	// Load config for exclude filters.
	cfg, hasCfg := loadConfig(hctx, ph)
	var cfgPtr *types.RevisionConfigData
	if hasCfg {
		cfgPtr = &cfg
	}

	// From the tree it records and its read of head to its advance, commit is
	// a head writer in the peer's head section (§6A invariant (2), R18-2): an
	// emit landed between its read and its write would be orphaned.
	// Its record writes (`commit (records)`) are its own, which auto-version
	// skips as it skips a transcription's: the version that holds them is
	// this commit's.
	endSection := h.beginTranscription(params.Prefix)
	defer endSection()

	// Build trie from current tree state.
	trieRoot, err := computeTrieRoot(hctx, params.Prefix, cfgPtr)
	if err != nil {
		resp, _ := handler.NewErrorResponse(500, "internal_error", "failed to build trie")
		return resp, nil
	}

	// Get current head (parent of new version).
	var parents []hash.Hash
	currentHead, hasHead := hctx.LocationIndex.Get(headPath(ph))
	if hasHead {
		parents = []hash.Hash{currentHead}
		currentVer, haveVer := loadVersion(hctx, currentHead)

		// EXTENSION-REVISION §6.1 (v3.1 Amendment 2): "when auto-version (or
		// explicit `commit`) emits a new version", every path bound in the
		// parent's trie and unbound since binds the canonical deletion marker.
		// Under §4.4.4 absence is no opinion, so a commit without this is a
		// delete that never travels. Marker-augmentation precedes dedup (v3.3,
		// D3): a deletion-only commit is a new version, not a no-op. One
		// spelling of the rule — the same helper AutoVersioner.fire runs.
		if haveVer {
			augmented, err := emitDeletionMarkers(hctx.Store, currentVer.Root, trieRoot, hctx.LocationIndex, params.Prefix, cfg)
			if err != nil {
				if iw, ok := tree.AsIncompleteWalk(err); ok {
					return walkFailure("commit", iw.WithDeclarer(currentVer.Root, currentHead)), nil
				}
				resp, _ := handler.NewErrorResponse(500, "internal_error", "failed to emit deletion markers")
				return resp, nil
			}
			trieRoot = augmented
		}

		// The per-file spike: a writing version's records are its base
		// state's, less those of the units it writes (per-file DRAFT 5
		// §12.3, [MUST], checked on receipt), as auto-version's are.
		if haveVer {
			r, _, _, err := writerRecords(hctx.Store, currentVer.Root, trieRoot)
			if err != nil {
				resp, _ := handler.NewErrorResponse(500, "internal_error", "the version's conflict records: "+err.Error())
				return resp, nil
			}
			trieRoot = r
		}
	}

	// §9.5 `commit (records)`, per-file §11.2: the live tree's records move
	// with the head, under the caller's capability. A record the caller may
	// not put refuses the whole commit here, before its first write. The
	// steps are bound after the head moves, and by a commit that dedups too:
	// it names the head, so the live tree comes into step with it.
	var recSteps []pfRecordStep
	steps, err := commitRecordSteps(hctx, params.Prefix, trieRoot)
	if err != nil {
		if _, ok := tree.AsIncompleteWalk(err); ok {
			return walkFailure("commit", err), nil
		}
		resp, _ := handler.NewErrorResponse(500, "internal_error", "the live tree's conflict records: "+err.Error())
		return resp, nil
	}
	if resp := authorizeRecordSteps(hctx, params.Prefix, steps); resp != nil {
		return resp, nil
	}
	recSteps = steps

	if hasHead {
		currentVer, haveVer := loadVersion(hctx, currentHead)
		// Dedup per EXTENSION-REVISION §6.2: if the current head already has
		// the same trie root, return it without creating a redundant entry.
		// Prevents trivial no-op commits, especially under auto-version ON.
		if haveVer && currentVer.Root == trieRoot {
			bindRecordSteps(hctx, params.Prefix, recSteps)
			result := types.RevisionCommitResultData{
				Version: currentHead,
				Root:    trieRoot,
			}
			resultEntity, err := result.ToEntity()
			if err != nil {
				resp, _ := handler.NewErrorResponse(500, "internal_error", "failed to create result entity")
				return resp, nil
			}
			return &handler.Response{Status: 200, Result: resultEntity}, nil
		}
	}

	// Create structural version entry: {root, parents}.
	version := types.RevisionEntryData{
		Root:    trieRoot,
		Parents: tree.SortedParents(parents),
	}

	versionEntity, err := version.ToEntity()
	if err != nil {
		resp, _ := handler.NewErrorResponse(500, "internal_error", "failed to create version entity")
		return resp, nil
	}
	versionHash, err := hctx.Store.Put(versionEntity)
	if err != nil {
		resp, _ := handler.NewErrorResponse(500, "internal_error", "failed to store version")
		return resp, nil
	}

	// Update head pointer.
	if _, resp := bind(hctx, headPath(ph), versionHash, "commit"); resp != nil {
		return resp, nil
	}

	// Advance active branch pointer if on a branch.
	activeBranch, onBranch := readStringEntity(hctx, activeBranchPath(ph))
	if onBranch && activeBranch != "" {
		if _, resp := bind(hctx, branchPath(ph, activeBranch), versionHash, "commit"); resp != nil {
			return resp, nil
		}
	}

	bindRecordSteps(hctx, params.Prefix, recSteps)

	result := types.RevisionCommitResultData{
		Version: versionHash,
		Root:    trieRoot,
	}
	resultEntity, err := result.ToEntity()
	if err != nil {
		resp, _ := handler.NewErrorResponse(500, "internal_error", "failed to create result entity")
		return resp, nil
	}

	return &handler.Response{
		Status: 200,
		Result: resultEntity,
	}, nil
}
