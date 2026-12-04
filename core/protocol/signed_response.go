package protocol

import (
	"errors"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Carried-request proposal DRAFT 2 §3a: every EXECUTE_RESPONSE is signed by
// its responder, with a system/signature over the response's content hash in
// `included`, and carries `request`, the content hash of the EXECUTE it
// answers. A response then verifies by its own bytes whatever carried it, on
// every binding: over a secure one it is depth of defense, over plain it is the
// only integrity a response has.

// RefusedRootHash is the name a refusal gives the root it refuses
// (carried-request DRAFT 4 §3a, F117): the content hash recomputed over the
// root received, under the format it arrived in, whatever the root is refused
// for. Recomputed, never read off the root's content_hash: on the path this
// exists for, the frame may be refused because that field does not bind.
// Zero when no hash can be computed — no type, no data, or a format this peer
// cannot compute — which is the request_id-only arm.
func RefusedRootHash(root entity.Entity) hash.Hash {
	if root.Type == "" || len(root.Data) == 0 {
		return hash.Hash{}
	}
	h, err := hash.ComputeFormat(root.ContentHash.Algorithm, root.Type, root.Data)
	if err != nil {
		return hash.Hash{}
	}
	return h
}

// SignResponse returns resp with `request` set to request (left absent when
// request is zero: §4.11's uncorrelated refusal answers a frame that could not
// be decoded) and signed by kp as identity. A root that is not an
// EXECUTE_RESPONSE is returned unchanged.
func SignResponse(kp crypto.Keypair, identity hash.Hash, resp entity.Envelope, request hash.Hash) (entity.Envelope, error) {
	if resp.Root.Type != types.TypeExecuteResponse {
		return resp, nil
	}
	rd, err := types.ExecuteResponseDataFromEntity(resp.Root)
	if err != nil {
		return entity.Envelope{}, fmt.Errorf("sign response: decode: %w", err)
	}
	rd.Request = request
	root, err := rd.ToEntity()
	if err != nil {
		return entity.Envelope{}, fmt.Errorf("sign response: encode: %w", err)
	}
	sig, err := types.SignatureData{
		Target:    root.ContentHash,
		Signer:    identity,
		Algorithm: crypto.KeyTypeString(kp.KeyType),
		Signature: kp.Sign(root.ContentHash.Bytes()),
	}.ToEntity()
	if err != nil {
		return entity.Envelope{}, fmt.Errorf("sign response: %w", err)
	}
	out := entity.NewEnvelope(root, nil)
	for _, e := range resp.Included {
		out.Include(e)
	}
	out.Include(sig)
	return out, nil
}

var (
	// ErrResponseUnsigned: the response carries neither a responder
	// signature nor `request`.
	ErrResponseUnsigned = errors.New("response is not signed (§3a)")
	// ErrResponseSignature: no signature over the response by the responder
	// verifies.
	ErrResponseSignature = errors.New("response signature does not verify under the responder's key (§3a)")
	// ErrResponseRequest: `request` is absent, or names another request.
	ErrResponseRequest = errors.New("response does not name the request it answers (§3a)")
	// ErrResponseIDOnly: validly signed, with no `request` — a refusal of a
	// frame whose root's hash could not be computed (carried-request DRAFT 4
	// §3a, F114 as F117 narrowed it).
	// It is ErrResponseRequest too: matching it by request_id alone is the
	// caller's decision, on a session only (core/peer).
	ErrResponseIDOnly = fmt.Errorf("%w: signed, naming no request (an id-only refusal)", ErrResponseRequest)
)

// VerifyResponse is §3a's caller test: resp is accepted only when a signature
// over it by responder (its system/peer entity) verifies under that key, and its `request` is
// the content hash of the request the caller sent. A response that fails is
// discarded and the request stays outstanding — a forged response must not be
// able to end a wait it could not answer.
//
// requireSigned decides the one transitional case, a response carrying
// neither field: an implementation built to the landed text signs nothing, so
// until §3a folds a caller on a secure binding still hears it (the channel
// protects it there), and a caller on plain does not (nothing does).
// A response that carries either field is held to both, always.
func VerifyResponse(resp entity.Envelope, responder entity.Entity, request hash.Hash, requireSigned bool) error {
	rd, err := types.ExecuteResponseDataFromEntity(resp.Root)
	if err != nil {
		return fmt.Errorf("verify response: decode: %w", err)
	}
	sigs := responseSignatures(resp)
	if len(sigs) == 0 && rd.Request.IsZero() {
		if requireSigned {
			return ErrResponseUnsigned
		}
		return nil
	}
	pd, err := types.PeerDataFromEntity(responder)
	if err != nil {
		return fmt.Errorf("%w: responder identity: %v", ErrResponseSignature, err)
	}
	kt, ok := pd.KeyTypeByte()
	if !ok {
		return fmt.Errorf("%w: responder key_type %q", ErrResponseSignature, pd.KeyType)
	}
	verified := false
	for _, sd := range sigs {
		if sd.Signer == responder.ContentHash && (sd.Algorithm == "" || sd.Algorithm == pd.KeyType) &&
			crypto.Verify(kt, pd.PublicKey, resp.Root.ContentHash.Bytes(), sd.Signature) {
			verified = true
			break
		}
	}
	if !verified {
		return ErrResponseSignature
	}
	if rd.Request.IsZero() {
		return ErrResponseIDOnly
	}
	if rd.Request != request {
		return ErrResponseRequest
	}
	return nil
}

// responseSignatures is every system/signature in resp.Included whose target
// is the response root. All are tried: a verifier that took the first would
// let the sender choose which one is checked.
func responseSignatures(resp entity.Envelope) []types.SignatureData {
	var out []types.SignatureData
	for _, e := range resp.Included {
		if e.Type != types.TypeSignature {
			continue
		}
		sd, err := types.SignatureDataFromEntity(e)
		if err == nil && sd.Target == resp.Root.ContentHash {
			out = append(out, sd)
		}
	}
	return out
}
