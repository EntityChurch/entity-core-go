package continuation

import (
	"context"
	"errors"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// --- install operation (R0/R1 — PROPOSAL-COHERENT-CAPABILITY-AUTHORITY §3) ---

// handleInstall creates a system/continuation (or system/continuation/join)
// entity at the resource-targeted path after running the R1 in-chain
// authorization check (EXTENSION-CONTINUATION §3.1a/§3.2 step 4) on the
// embedded dispatch_capability — the writer must appear as a granter
// anywhere in the cap's authority chain, NOT that the chain roots at the
// writer (a root check is the local sufficient condition only and breaks
// every cross-peer continuation). The continuation entity reaches the
// tree only via this operation; direct tree:put bypasses the validation.
//
// V7 §3.2 path-as-resource: the install path comes from
// EXECUTE.resource.targets[0]. Caller passes a system/continuation or
// system/continuation/join entity directly as params; the handler
// discriminates forward vs join on params.type — one op, two accepted types
// (PROPOSAL-PATH-AS-RESOURCE-HYGIENE).
func (h *Handler) handleInstall(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if hctx == nil || hctx.Store == nil || hctx.LocationIndex == nil {
		return handler.NewErrorResponse(500, "internal_error", "missing store or location index")
	}

	// The suspended path is drawn from effective_targets (§5.2, 0.8.2.20), never
	// resource.Targets[0]. §3.3's cardinality on the effective set: empty →
	// path_required, >1 → ambiguous_resource, a pattern → malformed_resource.
	installPath, resp := hctx.ResourceSubject("install")
	if resp != nil {
		return resp, nil
	}

	// Discriminate forward vs join on params.type. The continuation entity
	// itself is the params payload — no wrapper.
	var (
		dispatchCap hash.Hash
		contEntity  entity.Entity
		// installedJoin is set on the join branch so the §4 completion sweep
		// can start tracking the path — but only AFTER the bind succeeds, so a
		// rejected install never enters the sweep index.
		installedJoin *types.ContinuationJoinData
	)
	switch req.Params.Type {
	case types.TypeContinuation:
		var contData types.ContinuationData
		if err := ecf.Decode(req.Params.Data, &contData); err != nil {
			return handler.NewErrorResponse(400, "invalid_params",
				"could not decode system/continuation: "+err.Error())
		}
		if contData.Target == "" || contData.Operation == "" {
			return handler.NewErrorResponse(400, "invalid_continuation",
				"forward continuation requires target and operation")
		}
		if contData.DispatchCapability.IsZero() {
			return handler.NewErrorResponse(400, "missing_dispatch_capability",
				"continuation requires dispatch_capability for the deferred dispatch")
		}
		// G1 fail-closed: an unrecognized transform_ops op is rejected at
		// install, never silently skipped at advance (EXTENSION-CONTINUATION
		// §2.2 / §8.1). The op set is closed; unknown ops can't be analyzed
		// for the total/pure/bounded contract, so they must not persist.
		if badOp, ok := firstUnknownTransformOp(contData.ResultTransform); ok {
			return handler.NewErrorResponse(400, "unknown_transform_op",
				"unrecognized transform_ops op: "+badOp)
		}
		// Recognized-op argument-shape validation. EXTENSION-CONTINUATION
		// v1.15 §2.2 pins `400 invalid_transform_args` as the code for
		// the recognized-op-but-bad-args class (currently only
		// `collect_keys` with both `field` and `fields` set).
		if reason, ok := firstInvalidTransformOpArgs(contData.ResultTransform); ok {
			return handler.NewErrorResponse(400, "invalid_transform_args", reason)
		}
		// Merge-mode mutual exclusivity with result_field
		// (PROPOSAL-CONTINUATION-MERGE-ASSEMBLY §3). Both express "what
		// to do with the transformed value"; combining is ambiguous.
		if contData.ResultMerge && contData.ResultField != "" {
			return handler.NewErrorResponse(400, "invalid_continuation",
				"result_merge: true is mutually exclusive with result_field")
		}
		dispatchCap = contData.DispatchCapability
		var err error
		contEntity, err = contData.ToEntity()
		if err != nil {
			return handler.NewErrorResponse(500, "internal_error", "build continuation: "+err.Error())
		}
	case types.TypeContinuationJoin:
		var joinData types.ContinuationJoinData
		if err := ecf.Decode(req.Params.Data, &joinData); err != nil {
			return handler.NewErrorResponse(400, "invalid_params",
				"could not decode system/continuation/join: "+err.Error())
		}
		if joinData.DispatchCapability.IsZero() {
			return handler.NewErrorResponse(400, "missing_dispatch_capability",
				"continuation requires dispatch_capability for the deferred dispatch")
		}
		// G1 fail-closed, same discipline as unknown_transform_op: an
		// unrecognized on_incomplete is rejected at install rather than
		// silently defaulting to abandon at the deadline. Silently defaulting
		// would turn a typo'd "fire_partial" into a policy the installer did
		// not choose, discovered only when a round is already short.
		if !validOnIncomplete(joinData.OnIncomplete) {
			return handler.NewErrorResponse(400, "invalid_continuation",
				fmt.Sprintf("unrecognized on_incomplete %q: expected %q or %q",
					joinData.OnIncomplete, types.JoinOnIncompleteAbandon, types.JoinOnIncompleteFirePartial))
		}
		// A policy with no deadline can never fire — the round never ends.
		// Reject rather than accept a join whose stated policy is inert.
		if joinData.OnIncomplete != "" && joinData.CompletionDeadlineMs == nil {
			return handler.NewErrorResponse(400, "invalid_continuation",
				"on_incomplete requires completion_deadline_ms — without a deadline no round is ever incomplete")
		}
		// A fresh install starts a fresh round: never inherit a round clock,
		// per-slot statuses, or a round generation from the caller's params. A
		// join installed pre-set to round 500 would silently reject every slot
		// tagged for round 0 (§4.1) until the fan-out caught up.
		joinData.RoundStartedMs = nil
		joinData.ReceivedStatus = nil
		joinData.RoundID = 0
		dispatchCap = joinData.DispatchCapability
		installedJoin = &joinData
		var err error
		contEntity, err = joinData.ToEntity()
		if err != nil {
			return handler.NewErrorResponse(500, "internal_error", "build continuation: "+err.Error())
		}
	default:
		return handler.NewErrorResponse(400, "invalid_params",
			"install expects system/continuation or system/continuation/join in params, got "+req.Params.Type)
	}

	// Resolve dispatch_capability — required to be in envelope's included or local store.
	capEnt, ok := resolveCap(hctx, dispatchCap)
	if !ok {
		return handler.NewErrorResponse(404, "dispatch_capability_not_found",
			"referenced dispatch_capability not in envelope or local store")
	}

	// R1 in-chain authorization check (EXTENSION-CONTINUATION §3.1a, §3.2
	// step 4): walk the dispatch_capability's authority chain end-to-end and
	// require the writer's identity to appear as a granter ANYWHERE in the
	// chain — not that the chain roots at the writer. CheckCreatorAuthority
	// already implements this (it returns true on the first granter match at
	// any depth). The walker enforces chain reachability before identity
	// matching, so unreachable parents surface as 404 chain_unreachable
	// regardless of whether the writer matches at the leaf. For the local
	// case in-chain ⇔ rooted-at-installer, so local behavior is unchanged;
	// for cross-peer the chain is B-rooted with the installer in-chain as the
	// re-attenuation leaf granter (§4.2 case 3) and this check still passes.
	resolver := func(h hash.Hash) (entity.Entity, bool) {
		if ent, ok := hctx.Included[h]; ok {
			return ent, true
		}
		return hctx.Store.Get(h)
	}
	found, chain, err := capability.CheckCreatorAuthority(capEnt, hctx.AuthorHash, resolver, capability.IncludedSignatureResolver(hctx.Included))
	if err != nil {
		if errors.Is(err, ecerrors.ErrChainUnreachable) {
			return handler.NewErrorResponse(404, "chain_unreachable",
				"dispatch_capability authority chain not fully resolvable from envelope or store")
		}
		if errors.Is(err, ecerrors.ErrChainTooDeep) {
			return handler.NewErrorResponse(400, "chain_too_deep",
				"dispatch_capability authority chain exceeds maximum depth")
		}
		return handler.NewErrorResponse(500, "internal_error", "chain walk: "+err.Error())
	}
	if !found {
		// Per proposal §3.2: do NOT persist the chain on rejection — rejected
		// requests must not contribute to local state.
		return handler.NewErrorResponse(403, "embedded_cap_unauthorized",
			"writer identity not in dispatch_capability authority chain")
	}

	// The deferred dispatch verifies this chain long after this request, so
	// install keeps what that verification reads (companion DRAFT 4 item 20,
	// §3.2 step 5 is the model): every link, the system/peer entities they
	// name, and each link's granter signatures through keep. Not on rejection
	// (above): a refused request contributes nothing to local state.
	//
	// The chain is retained under this continuation's generation: its install
	// path and its dispatch_capability (companion DRAFT 9 item 6), before the
	// continuation is bound. Its authority ends when the continuation does —
	// exhaustion, abandon — or when any write unbinds or replaces it. An
	// install over a bound path ends the replaced continuation's generation
	// once this binding commits (a link both chains hold stays held); if this
	// install fails first, its own generation ends and the continuation
	// already bound holds what it held.
	authority, ok := handler.BoundAuthority(contEntity)
	if !ok {
		return handler.NewErrorResponse(500, "internal_error", "continuation names no dispatch_capability")
	}
	retention, err := hctx.BeginBoundRetention(installPath, authority)
	if err != nil {
		return handler.NewErrorResponse(500, "storage_error", err.Error())
	}
	defer retention.Abandon()
	if err := hctx.KeepChain(chain, retention.Effect()); err != nil {
		return handler.NewErrorResponse(500, "storage_error", "keep dispatch_capability chain: "+err.Error())
	}

	// Persist continuation entity and write to tree.
	contHash, err := hctx.Store.Put(contEntity)
	if err != nil {
		return handler.NewErrorResponse(500, "internal_error", "store continuation: "+err.Error())
	}
	if _, err := hctx.TreeSet(installPath, contHash, "install"); err != nil {
		return handler.NewErrorResponse(500, "storage_error", "bind continuation: "+err.Error())
	}
	if err := retention.Bound(); err != nil {
		return handler.NewErrorResponse(500, "storage_error", "release the replaced continuation's chain: "+err.Error())
	}
	if installedJoin != nil {
		h.noteJoinPath(installPath, *installedJoin)
	}

	return handler.NewResponse(200, types.TypeContinuationInstallResult,
		types.ContinuationInstallResultData{Path: installPath})
}

// resolveCap looks up a capability entity by hash, preferring the envelope's
// Included set (in-flight cap) over the local content store (replicated cap).
func resolveCap(hctx *handler.HandlerContext, h hash.Hash) (entity.Entity, bool) {
	if ent, ok := hctx.Included[h]; ok {
		return ent, true
	}
	return hctx.Store.Get(h)
}

// continuationEffect names the declared effect that retains a continuation's
// dispatch_capability chain: the continuation at its install path, in
// canonical form, so install and the end event name it the same way.
func continuationEffect(hctx *handler.HandlerContext, path string) string {
	return store.EffectAt("continuation", capability.Canonicalize(path, hctx.LocalPeerID))
}
