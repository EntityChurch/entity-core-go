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
// `included`, and carries `request`, the name of the envelope it answers
// (DRAFT 6: RequestName). A response then verifies by its own bytes whatever carried it, on
// every binding: over a secure one it is depth of defense, over plain it is the
// only integrity a response has.

// SignResponse returns resp with `request` set to request (left absent when
// request is zero: a refusal of a frame this peer could not establish, which
// names nothing and ends nothing, DRAFT 6 §3a) and signed by kp as identity,
// its root and signature authored under format: the connection's active
// content_hash_format (§4.5a item 1), never the home format by default — a
// home that negotiated down authors its framing under what it negotiated. The
// result and anything else in `included` is content and keeps its own format
// (item 2). A root that is not an EXECUTE_RESPONSE is returned unchanged.
func SignResponse(kp crypto.Keypair, identity hash.Hash, resp entity.Envelope, request hash.Hash, format byte) (entity.Envelope, error) {
	if resp.Root.Type != types.TypeExecuteResponse {
		return resp, nil
	}
	rd, err := types.ExecuteResponseDataFromEntity(resp.Root)
	if err != nil {
		return entity.Envelope{}, fmt.Errorf("sign response: decode: %w", err)
	}
	rd.Request = request
	root, err := rd.ToEntityFormat(format)
	if err != nil {
		return entity.Envelope{}, fmt.Errorf("sign response: encode: %w", err)
	}
	sig, err := types.SignatureData{
		Target: root.ContentHash,
		Signer: identity,

		Signature: kp.Sign(root.ContentHash.Bytes()),
	}.ToEntityFormat(format)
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
	// ErrResponseRequest: `request` is absent, or names another envelope.
	// A signed response with no `request` is a refusal of a frame its
	// responder could not establish: information only, never matched — not
	// by request_id either (DRAFT 6 §3a; DRAFT 3's id-only match is
	// withdrawn).
	ErrResponseRequest = errors.New("response does not name the request it answers (§3a)")
)

// VerifyResponse is §3a's caller test: resp is accepted only when a signature
// over it by responder (its system/peer entity) verifies under that key, and
// its `request` is request — the RequestName of the envelope the caller sent
// (DRAFT 6). Matching on the root's hash instead is F120: a broken copy of the
// envelope, written ahead of it, earns a refusal the caller would accept. A response that fails is
// discarded and the request stays outstanding — a forged response must not be
// able to end a wait it could not answer.
//
// A response carrying neither field is refused like any other that fails, on
// every binding (§3.3, 0.8.3.27): there is no unsigned response.
func VerifyResponse(resp entity.Envelope, responder entity.Entity, request hash.Hash) error {
	rd, err := types.ExecuteResponseDataFromEntity(resp.Root)
	if err != nil {
		return fmt.Errorf("verify response: decode: %w", err)
	}
	sigs := responseSignatures(resp)
	if len(sigs) == 0 && rd.Request.IsZero() {
		return ErrResponseUnsigned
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
		if sd.Signer == responder.ContentHash &&
			crypto.Verify(kt, pd.PublicKey, resp.Root.ContentHash.Bytes(), sd.Signature) {
			verified = true
			break
		}
	}
	if !verified {
		return ErrResponseSignature
	}
	if rd.Request.IsZero() || rd.Request != request {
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

// VerifyResponseForAudience is §3.3's acceptance rule as core -M M2 extends
// it: a response to a request whose audience is the session's peer (or names
// none) verifies under the session's key, as VerifyResponse; one whose
// audience is another peer verifies only under a carried system/peer whose
// derived peer_id (§7.4) is that audience (-M Am. 1 §9.1, §9.3). Every carried
// candidate is tried and none is chosen by order; the session's key decides
// nothing for such a request, so the session peer's own answer to it is
// discarded like any response that does not verify.
//
// One refusal is the session's peer's own whatever the audience: a refusal
// judged before member types, the drain's 503 session_closing (§4.0; §5.2's
// "What comes before the order": every other refusal before member types is
// the receive boundary's and names no envelope). No peer that audience names
// judged anything, so M2 does not bind it (-M Am. 2 §10.1, R-M1), and it is
// accepted under the session's key. It ends the wait with "not admitted,
// resend": it grants nothing, and the session's peer could as well have sent
// nothing. Any other answer the session's key signs, for another audience, is
// still discarded.
func VerifyResponseForAudience(resp entity.Envelope, session entity.Entity, sessionPeer crypto.PeerID, audience string, request hash.Hash) error {
	if audience == "" || crypto.PeerID(audience) == sessionPeer {
		return VerifyResponse(resp, session, request)
	}
	if IsSessionClosing(resp) && VerifyResponse(resp, session, request) == nil {
		return nil
	}
	tried := false
	for _, e := range resp.Included {
		if e.Type != types.TypePeer || !derivesTo(e, crypto.PeerID(audience)) {
			continue
		}
		tried = true
		if VerifyResponse(resp, e, request) == nil {
			return nil
		}
	}
	if !tried {
		return fmt.Errorf("%w: the request's audience %s is not the session's peer and no carried system/peer derives to it (-M M2)", ErrResponseSignature, audience)
	}
	return ErrResponseSignature
}

// IsSessionClosing reports whether resp is the drain's refusal, 503
// session_closing (§4.0): the one refusal judged before member types that
// names its envelope (-M Am. 2 §10.1).
func IsSessionClosing(resp entity.Envelope) bool {
	rd, err := types.ExecuteResponseDataFromEntity(resp.Root)
	if err != nil || rd.Status != 503 {
		return false
	}
	var errEnt entity.Entity
	if decodeRawEntity(rd.Result, &errEnt) != nil {
		return false
	}
	var ed types.ErrorData
	return decodeEntity(errEnt.Data, &ed) == nil && ed.Code == "session_closing"
}

// derivesTo reports whether the system/peer e derives to pid (§7.4).
func derivesTo(e entity.Entity, pid crypto.PeerID) bool {
	pd, err := types.PeerDataFromEntity(e)
	if err != nil {
		return false
	}
	kt, ok := pd.KeyTypeByte()
	if !ok {
		return false
	}
	got, err := crypto.PeerIDFromPublicKey(pd.PublicKey, kt)
	return err == nil && got == pid
}
