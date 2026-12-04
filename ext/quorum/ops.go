package quorum

import (
	"context"
	"errors"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// handleCreate writes a system/quorum entity at its canonical path
// system/quorum/{quorum_id_hex} per §6.1. The quorum entity is structural
// and not signed; authorization for :create is per coherent-capability §8.
func (h *Handler) handleCreate(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	var authorize func(string) *handler.Response
	if hctx != nil {
		authorize = func(path string) *handler.Response { return hctx.CheckCallerPath(req.Operation, path) }
	}
	return h.Create(hctx, req.Params, authorize)
}

// Create is quorum:create's effect for a handler that serves the caller:
// QUORUM's own dispatch, or one that composes it in-process (IDENTITY's
// create_quorum). The quorum's path is derived from its hash, so dispatch
// never saw it: it is §6.8 row 1, and the call site decides the row —
// authorize checks it under the operation the caller INVOKED, with that
// handler's serve bound. A composer's context names its own handler and
// operation, so QUORUM cannot check for it; a nil authorize refuses rather
// than writing unchecked.
func (h *Handler) Create(hctx *handler.HandlerContext, params entity.Entity, authorize func(path string) *handler.Response) (*handler.Response, error) {
	if authorize == nil {
		return handler.NewErrorResponse(500, "internal_error",
			"quorum create: no caller authorization for the derived path")
	}
	if hctx == nil || hctx.Store == nil || hctx.LocationIndex == nil {
		return handler.NewErrorResponse(500, "internal_error",
			"missing store or location index")
	}
	body, err := types.QuorumCreateRequestDataFromEntity(params)
	if err != nil {
		return handler.NewErrorResponse(400, "invalid_request",
			"decode QuorumCreateRequest: "+err.Error())
	}
	q := body.QuorumData
	ent, err := q.ToEntity()
	if err != nil {
		return handler.NewErrorResponse(500, "internal_error", err.Error())
	}
	if resp := authorize(QuorumPath(ent.ContentHash)); resp != nil {
		return resp, nil
	}
	// QUORUM §6.6 defines no code for a malformed quorum, so it is 400's
	// default (companion DRAFT 12 item 38: the unit is the code slot, and
	// invalid_quorum was a fifth undefined spelling in it).
	if err := validateQuorum(q); err != nil {
		return handler.NewErrorResponse(400, "invalid_request", err.Error())
	}
	if _, err := hctx.Store.Put(ent); err != nil {
		return handler.NewErrorResponse(500, "storage_error", err.Error())
	}
	if _, err := hctx.TreeSet(QuorumPath(ent.ContentHash), ent.ContentHash, "create"); err != nil {
		return handler.NewErrorResponse(500, "storage_error", "bind quorum: "+err.Error())
	}
	return handler.NewResponse(200, types.TypeQuorumCreateResult,
		types.QuorumCreateResultData{QuorumID: ent.ContentHash})
}

// handleUpdate produces a quorum-update attestation per §6.2. Validates
// structural invariants, delegates to attestation:create with the
// quorum-update properties shape, binds at system/quorum/{q}/event/{h},
// and invalidates the signer-set cache on success.
func (h *Handler) handleUpdate(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if hctx == nil || hctx.Store == nil || hctx.LocationIndex == nil {
		return handler.NewErrorResponse(500, "internal_error",
			"missing store or location index")
	}
	h.mu.RLock()
	att := h.att
	h.mu.RUnlock()
	if att == nil {
		return handler.NewErrorResponse(503, "service_unavailable",
			"quorum handler attestation dependency not wired")
	}
	body, err := types.QuorumUpdateRequestDataFromEntity(req.Params)
	if err != nil {
		return handler.NewErrorResponse(400, "invalid_request",
			"decode QuorumUpdateRequest: "+err.Error())
	}
	if resp := namesTheQuorum(hctx, req.Operation, body.QuorumID); resp != nil {
		return resp, nil
	}
	props, err := types.EncodeProperties(types.QuorumUpdateProperties{
		Kind:         types.KindQuorumUpdate,
		NewSigners:   body.NewSigners,
		NewThreshold: body.NewThreshold,
	})
	if err != nil {
		return handler.NewErrorResponse(500, "internal_error", err.Error())
	}
	updateAtt := types.AttestationData{
		Attesting:  body.QuorumID,
		Attested:   body.QuorumID,
		Properties: props,
		Supersedes: body.Supersedes,
	}
	// Compute the binding path: system/quorum/{q}/event/{att_hash}.
	// Pre-compute the entity to know the hash for the path.
	//
	// The path is derived here, not named by the caller, so dispatch never
	// saw it: it is §6.8 row 1 (a path a handler touches in service of the
	// caller's request), checked against the caller's capability and the
	// serve bound before anything else judges the request (D DRAFT 3's
	// order: the path, then admission). Until 2026-11-03 TreeSet fell back
	// to the handler's own grant — which QUORUM does not have — so a caller
	// holding only system/quorum/{q} wrote under …/event/ (rust G-R34-2).
	ent, err := updateAtt.ToEntity()
	if err != nil {
		return handler.NewErrorResponse(500, "internal_error", err.Error())
	}
	path := QuorumEventPath(body.QuorumID, ent.ContentHash)
	if resp := hctx.CheckCallerPath(req.Operation, path); resp != nil {
		return resp, nil
	}
	if body.NewThreshold < 1 || body.NewThreshold > uint64(len(body.NewSigners)) {
		return handler.NewErrorResponse(400, "invalid_request",
			"new_threshold must be >= 1 and <= |new_signers|")
	}
	if !IsQuorumID(hctx.Store, hctx.LocationIndex, body.QuorumID) {
		return handler.NewErrorResponse(404, "quorum_not_found", body.QuorumID.String())
	}
	attHash, err := att.Create(hctx, path, updateAtt)
	if err != nil {
		return handler.NewErrorResponse(400, "invalid_request", err.Error())
	}
	return handler.NewResponse(200, types.TypeQuorumUpdateResult,
		types.QuorumUpdateResultData{UpdateHash: attHash})
}

// handlePublish produces a quorum-publish attestation per §6.3. Validates
// signers / threshold match the current signer set on initial publish (no
// supersedes); supersedes-chain publishes are validated by the previous
// signer set per §3.3 (validation runs in the sync hook on arrival).
func (h *Handler) handlePublish(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if hctx == nil || hctx.Store == nil || hctx.LocationIndex == nil {
		return handler.NewErrorResponse(500, "internal_error",
			"missing store or location index")
	}
	h.mu.RLock()
	att := h.att
	h.mu.RUnlock()
	if att == nil {
		return handler.NewErrorResponse(503, "service_unavailable",
			"quorum handler attestation dependency not wired")
	}
	body, err := types.QuorumPublishRequestDataFromEntity(req.Params)
	if err != nil {
		return handler.NewErrorResponse(400, "invalid_request",
			"decode QuorumPublishRequest: "+err.Error())
	}
	if resp := namesTheQuorum(hctx, req.Operation, body.QuorumID); resp != nil {
		return resp, nil
	}
	props, err := types.EncodeProperties(types.QuorumPublishProperties{
		Kind:            types.KindQuorumPublish,
		Signers:         body.Signers,
		Threshold:       body.Threshold,
		PublishedHandle: body.PublishedHandle,
	})
	if err != nil {
		return handler.NewErrorResponse(500, "internal_error", err.Error())
	}
	merged := types.MergeProperties(props, body.ExtraProperties)
	publishAtt := types.AttestationData{
		Attesting:  body.QuorumID,
		Attested:   body.QuorumID,
		Properties: merged,
		Supersedes: body.Supersedes,
	}
	ent, err := publishAtt.ToEntity()
	if err != nil {
		return handler.NewErrorResponse(500, "internal_error", err.Error())
	}
	// The derived event path is §6.8 row 1, first (see handleUpdate).
	path := QuorumEventPath(body.QuorumID, ent.ContentHash)
	if resp := hctx.CheckCallerPath(req.Operation, path); resp != nil {
		return resp, nil
	}
	if !IsQuorumID(hctx.Store, hctx.LocationIndex, body.QuorumID) {
		return handler.NewErrorResponse(404, "quorum_not_found", body.QuorumID.String())
	}
	if body.Threshold < 1 || body.Threshold > uint64(len(body.Signers)) {
		return handler.NewErrorResponse(400, "invalid_request",
			"threshold must be >= 1 and <= |signers|")
	}
	// Initial publish: signers/threshold MUST match current_signer_set.
	// Subsequent publishes are signed by the previous quorum (per §3.3); the
	// caller is responsible for matching the supersedes-chain key.
	if body.Supersedes == nil {
		curSigners, curThreshold, err := h.CurrentSignerSet(body.QuorumID)
		var forked *QuorumChainForkedError
		if errors.As(err, &forked) {
			// companion DRAFT 11 item 31: a forked chain determines no set,
			// so there is nothing to match. QUORUM §6.6 (companion DRAFT 12
			// item 38) names the answer, carrying quorum_id and the fork
			// point in the message.
			return handler.NewErrorResponse(409, "quorum_chain_forked", err.Error())
		}
		var unavailable *ResolverError
		if errors.As(err, &unavailable) {
			// companion DRAFT 14 item 47: QUORUM §6.6's 400 row for §5.3.1's
			// error, which had no status.
			return handler.NewErrorResponse(400, "quorum_resolver_unavailable", err.Error())
		}
		if err != nil {
			return handler.NewErrorResponse(500, "internal_error", err.Error())
		}
		// companion DRAFT 13 item 41: the same signers as a set, and the
		// same threshold. K-of-N counts each signer once, so order and
		// repetition carry nothing. QUORUM §6.6 defines no code for a
		// mismatch, so it is 400's default (item 38).
		if !signerSetsEqual(body.Signers, curSigners) || body.Threshold != curThreshold {
			return handler.NewErrorResponse(400, "invalid_request",
				"initial publish signers/threshold MUST match current_signer_set")
		}
	}
	attHash, err := att.Create(hctx, path, publishAtt)
	if err != nil {
		return handler.NewErrorResponse(400, "invalid_request", err.Error())
	}
	return handler.NewResponse(200, types.TypeQuorumPublishResult,
		types.QuorumPublishResultData{PublishHash: attHash})
}

// handleVerify wraps current_signer_set + verify_k_of_n_signatures per §6.4.
// Returns the validation result and the set of constituents whose signatures
// were verified.
func (h *Handler) handleVerify(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if hctx == nil || hctx.Store == nil || hctx.LocationIndex == nil {
		return handler.NewErrorResponse(500, "internal_error",
			"missing store or location index")
	}
	body, err := types.QuorumVerifyRequestDataFromEntity(req.Params)
	if err != nil {
		return handler.NewErrorResponse(400, "invalid_request",
			"decode QuorumVerifyRequest: "+err.Error())
	}
	signers, threshold, err := h.CurrentSignerSet(body.QuorumID)
	var forked *QuorumChainForkedError
	if errors.As(err, &forked) {
		// companion DRAFT 11 item 31: a forked chain determines no set, and
		// nothing verifies as the quorum. A read, not a refusal: 200 with
		// the reason (companion DRAFT 12 item 38, QUORUM §6.4).
		return handler.NewResponse(200, types.TypeQuorumVerifyResult,
			types.QuorumVerifyResultData{Valid: false, SignedBy: []hash.Hash{}, Reason: types.QuorumVerifyReasonChainForked})
	}
	var unavailable *ResolverError
	if errors.As(err, &unavailable) {
		// companion DRAFT 14 item 47: answered as a read, as a fork is —
		// no set is determined. reason's second value.
		return handler.NewResponse(200, types.TypeQuorumVerifyResult,
			types.QuorumVerifyResultData{Valid: false, SignedBy: []hash.Hash{}, Reason: types.QuorumVerifyReasonResolverUnavailable})
	}
	if err != nil {
		if !IsQuorumID(hctx.Store, hctx.LocationIndex, body.QuorumID) {
			return handler.NewErrorResponse(404, "quorum_not_found", err.Error())
		}
		return handler.NewErrorResponse(500, "internal_error", err.Error())
	}
	signedBy, ok := VerifyKOfNSignatures(hctx.Store, hctx.LocationIndex, body.EntityHash, signers, threshold)
	if signedBy == nil {
		signedBy = []hash.Hash{}
	}
	return handler.NewResponse(200, types.TypeQuorumVerifyResult,
		types.QuorumVerifyResultData{Valid: ok, SignedBy: signedBy})
}

// validateQuorum enforces the §3.1 invariants: threshold >= 1; threshold
// <= |signers|; signers non-empty; all signer hashes non-zero.
func validateQuorum(q types.QuorumData) error {
	if len(q.Signers) == 0 {
		return errString("signers must be non-empty")
	}
	if q.Threshold < 1 || q.Threshold > uint64(len(q.Signers)) {
		return errString("threshold must be >= 1 and <= |signers|")
	}
	for _, s := range q.Signers {
		if s.IsZero() {
			return errString("signer hash must be non-zero")
		}
	}
	return nil
}

// signerSetsEqual reports whether a and b name the same signers as a set:
// order and repetition carry nothing, because K-of-N counts each signer once
// (QUORUM §4.1; companion DRAFT 13 item 41).
func signerSetsEqual(a, b []hash.Hash) bool {
	set := func(xs []hash.Hash) map[hash.Hash]struct{} {
		m := make(map[hash.Hash]struct{}, len(xs))
		for _, x := range xs {
			m[x] = struct{}{}
		}
		return m
	}
	sa, sb := set(a), set(b)
	if len(sa) != len(sb) {
		return false
	}
	for x := range sa {
		if _, ok := sb[x]; !ok {
			return false
		}
	}
	return true
}

// namesTheQuorum is companion DRAFT 14 item 44 for :update and :publish: the
// resource's single effective target is the quorum's path,
// system/quorum/{hex(params.quorum_id)}, and any other path is 400
// invalid_request. Core §3.3's cardinality rules apply as written. The
// subject is the effective set (core §6.8): a handler that acted on Q while
// dispatch authorized Q′ acted on a subject nobody checked. The event path
// is derived, and checked against the caller after this (§6.8 row 1).
func namesTheQuorum(hctx *handler.HandlerContext, op string, quorumID hash.Hash) *handler.Response {
	subject, resp := hctx.ResourceSubject(op)
	if resp != nil {
		return resp
	}
	if capability.Canonicalize(subject, hctx.LocalPeerID) != capability.Canonicalize(QuorumPath(quorumID), hctx.LocalPeerID) {
		r, err := handler.NewErrorResponse(400, "invalid_request",
			op+": the resource must name the quorum, "+QuorumPath(quorumID)+"; got "+subject)
		if err != nil {
			return &handler.Response{Status: 400}
		}
		return r
	}
	return nil
}
