package protocol

import (
	"context"
	"errors"

	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// SignatureHandlerPattern is the signature handler's pattern (core §6.2).
const SignatureHandlerPattern = "system/signature"

// SignatureHandler is the system/signature handler (core §6.2, post-0.8.3.30
// C DRAFT 7 item 3c). Its one operation, keep, is how a party other than the
// peer stores a signature: it verifies, then stores at the invariant pointer.
// Authority is on the operation, never on paths, so the manifest declares no
// scope: the store is the peer's own write under keep's contract.
//
// Two roads (DRAFT 1 §2.3, X-2): an EXECUTE with no author, or the peer's
// own, is the peer's own keep (HandlerContext.KeepSignature: any signer, held
// bound or retained). An EXECUTE whose author is not this peer
// (capability.AtCallersRequest) is a remote caller's
// (HandlerContext.KeepAtCallersRequest): it names the path P where the
// target is held, signs as its author, may get P, and is answered held only
// when the target is bound at P. keep is in no default grant this peer
// writes.
//
// Required of a peer that hosts a handler that keeps a signature, and only of
// that peer.
type SignatureHandler struct{}

// NewSignatureHandler returns the system/signature handler.
func NewSignatureHandler() *SignatureHandler { return &SignatureHandler{} }

// Name returns the handler name.
func (h *SignatureHandler) Name() string { return "signature" }

// Manifest returns the handler's self-description.
func (h *SignatureHandler) Manifest() types.HandlerManifestData {
	return types.HandlerManifestData{
		Pattern: SignatureHandlerPattern,
		Name:    "signature",
		Operations: map[string]types.HandlerOperationSpec{
			"keep": {InputType: types.TypeSignatureKeepRequest, OutputType: types.TypeSignatureKeepResult},
		},
	}
}

// Handle dispatches system/signature operations.
func (h *SignatureHandler) Handle(_ context.Context, req *handler.Request) (*handler.Response, error) {
	if req.Operation != "keep" {
		return handler.NewErrorResponse(501, "unsupported_operation",
			"signature handler does not support operation: "+req.Operation)
	}
	if req.Context == nil {
		return handler.NewErrorResponse(500, "internal_error", "no execution context")
	}
	in, err := types.SignatureKeepRequestRawFromEntity(req.Params)
	if err != nil {
		return handler.NewErrorResponse(400, "invalid_params", "failed to decode keep-request: "+err.Error())
	}
	if len(in.Signature) == 0 || len(in.Identity) == 0 {
		return handler.NewErrorResponse(400, "invalid_params", "keep-request requires signature and identity")
	}
	sig, err := entity.NewEntity(types.TypeSignature, in.Signature)
	if err != nil {
		return handler.NewErrorResponse(400, "invalid_params", "keep-request signature: "+err.Error())
	}
	identity, err := entity.NewEntityFormat(hash.AlgorithmSHA256, types.TypePeer, in.Identity)
	if err != nil {
		return handler.NewErrorResponse(400, "invalid_params", "keep-request identity: "+err.Error())
	}
	// The own-identity branch is the peer's own act, read from the dispatch's
	// explicit state (B-466; -F F17), never from the author: a sub-dispatch's
	// author defaults to this peer. Anything else is bounded as a caller's
	// keep, by the authority it runs under (handler.ActAuthority).
	keep := req.Context.KeepSignature
	if !req.Context.PeerOwnAct() {
		keep = req.Context.KeepAtCallersRequest
	}
	kept, err := keep(sig, identity)
	switch {
	case errors.Is(err, handler.ErrPathRequired), errors.Is(err, handler.ErrAmbiguousResource), errors.Is(err, handler.ErrMalformedResource):
		return handler.NewErrorResponse(400, err.Error(), "keep at a remote caller's request names exactly one concrete resource path, at which the target is held")
	case errors.Is(err, handler.ErrKeepInvalidParams):
		return handler.NewErrorResponse(400, "invalid_params",
			"keep-request: signature is not a system/signature, identity is not a system/peer, or (at a remote caller's request) signer is not the author or the resource is a signature pointer")
	case errors.Is(err, handler.ErrSignatureUnverified):
		return handler.NewErrorResponse(400, "signature_unverified",
			"the signature does not verify under the key its signer names, over the target it names")
	case errors.Is(err, handler.ErrUnsupportedKeyType):
		return handler.NewErrorResponse(400, "unsupported_key_type", "this peer does not verify signatures under the identity's key_type")
	case errors.Is(err, handler.ErrKeepCannotReadPath):
		return handler.NewErrorResponse(403, "capability_denied", "the presented capability does not authorize system/tree:get on the resource path")
	case errors.Is(err, handler.ErrTargetNotHeld):
		return handler.NewErrorResponse(404, "target_not_held", "this peer does not hold the entity the signature's target names")
	case errors.Is(err, ecerrors.ErrStorage):
		// 500 storage_error / 507 storage_full (core -K K8).
		return nil, err
	case err != nil:
		return handler.NewErrorResponse(500, "internal_error", err.Error())
	}
	return handler.NewResponse(200, types.TypeSignatureKeepResult,
		types.SignatureKeepResultData{Path: kept.Path, Stored: kept.Stored})
}
