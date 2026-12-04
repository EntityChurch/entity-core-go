package protocol

import (
	"context"
	"errors"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// SignatureHandlerPattern is the signature handler's pattern (core §6.2).
const SignatureHandlerPattern = "system/signature"

// SignatureHandler is the system/signature handler (core §6.2, post-0.8.3.30
// C DRAFT 7 item 3c). Its one operation, keep, is how a party other than the
// peer stores a signature: it verifies, then stores at the invariant pointer
// (HandlerContext.KeepSignature). Authority is on the operation, never on
// paths, so the manifest declares no scope: the store is the peer's own
// write under keep's contract.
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
	kept, err := req.Context.KeepSignature(sig, identity)
	switch {
	case errors.Is(err, handler.ErrKeepInvalidParams):
		return handler.NewErrorResponse(400, "invalid_params",
			"keep-request: signature is not a system/signature, or identity is not a system/peer")
	case errors.Is(err, handler.ErrSignatureUnverified):
		return handler.NewErrorResponse(400, "signature_unverified",
			"the signature does not verify under the key its signer names, over the target it names")
	case errors.Is(err, handler.ErrUnsupportedKeyType):
		return handler.NewErrorResponse(400, "unsupported_key_type", "this peer does not verify signatures under the identity's key_type")
	case errors.Is(err, handler.ErrTargetNotHeld):
		return handler.NewErrorResponse(404, "target_not_held", "this peer does not hold the entity the signature's target names")
	case err != nil:
		return handler.NewErrorResponse(500, "internal_error", err.Error())
	}
	return handler.NewResponse(200, types.TypeSignatureKeepResult,
		types.SignatureKeepResultData{Path: kept.Path, Stored: kept.Stored})
}
