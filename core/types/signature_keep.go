package types

import (
	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
)

// Signature handler types (core §6.2, post-0.8.3.30 C DRAFT 4 item 3c).
const (
	TypeSignatureKeepRequest = "system/signature/keep-request"
	TypeSignatureKeepResult  = "system/signature/keep-result"
)

// SignatureKeepRequestData is the input of system/signature:keep, as a
// caller builds it: the signature to keep and the identity its `signer`
// names. identity is required (C DRAFT 5); the pointer exists so a check set
// can send a request without it. A handler judges what arrived through
// SignatureKeepRequestRaw, never this.
type SignatureKeepRequestData struct {
	Signature SignatureData `cbor:"signature"`
	Identity  *PeerData     `cbor:"identity,omitempty"`
}

// SignatureKeepRequestRaw is keep-request's two members exactly as carried.
// Both are data maps inside params, not entities, so nothing upstream of the
// handler preserves their members: keep judges these bytes, never a decoded
// and rebuilt value (C DRAFT 7, A-K40-9).
type SignatureKeepRequestRaw struct {
	Signature cbor.RawMessage `cbor:"signature"`
	Identity  cbor.RawMessage `cbor:"identity"`
}

// SignatureKeepRequestRawFromEntity decodes a keep-request entity's data into
// its members as carried. A missing member is nil.
func SignatureKeepRequestRawFromEntity(e entity.Entity) (SignatureKeepRequestRaw, error) {
	var d SignatureKeepRequestRaw
	if err := ecf.Decode(e.Data, &d); err != nil {
		return SignatureKeepRequestRaw{}, err
	}
	return d, nil
}

// SignatureKeepResultData is the output of system/signature:keep.
type SignatureKeepResultData struct {
	Path   string `cbor:"path"`
	Stored bool   `cbor:"stored"`
}

// SignatureKeepRequestDataFromEntity decodes a keep-request entity's data.
func SignatureKeepRequestDataFromEntity(e entity.Entity) (SignatureKeepRequestData, error) {
	var d SignatureKeepRequestData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return SignatureKeepRequestData{}, err
	}
	return d, nil
}
