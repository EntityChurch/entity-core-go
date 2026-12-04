package protocol

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/session"
	"go.entitychurch.org/entity-core-go/core/types"
)

// The connect exchange of a session-mode connection (core post-0.8.3.25 S-2):
// after the handshake the responder sends its hello as its first frame, with
// a proof of its key over the session's binding h; the initiator checks it,
// then sends authenticate with its own proof. Neither proof signs a hello or
// a list — every declaration crosses inside the session, under keys only the
// two proven peers hold. There is no nonce: h is unique per session.

// proofChannelHolds is K-1's check on a session proof's channel: a proof that
// names a binding is refused unless it is the one the session runs over.
// Absence follows the one trigger for §3a, K-1 and K-2 (carried-request DRAFT
// 3 §3a, F113; channel DRAFT 4 §3, §4.4 rule 5): over a binding that is not
// secure it is refused from the first build, since no peer runs one without
// K-1; over a secure binding it is accepted until the fold, while rust and py
// build K-1.
func proofChannelHolds(pd types.SessionProofData, channel string) bool {
	if pd.Channel == "" {
		return session.Secure(channel)
	}
	return pd.Channel == channel
}

// proofDeclarationsHold is K-2's check: a proof that names declarations must
// name the declaration entity it arrived with, hashed as the proof's own hash
// is (§4.5a, the floor) from its type and data — never the carried
// content_hash. Absence is refused over a binding that is not secure and
// accepted over a secure one until the fold, as for channel.
func proofDeclarationsHold(pd types.SessionProofData, declared entity.Entity, channel string) bool {
	if pd.Declarations == nil {
		return session.Secure(channel)
	}
	h, err := entity.NewEntityFormat(hash.AlgorithmSHA256, declared.Type, declared.Data)
	return err == nil && h.ContentHash == *pd.Declarations
}

// ErrSessionHello is an initiator's refusal of the responder's first frame.
// Any failure ends the session with no frame (§4.7).
var ErrSessionHello = errors.New("session hello refused")

// sessionProof builds kp's proof for role over the binding value of the
// channel binding named channel (K-1), covering the declaration entity it is
// sent with (K-2), and its signature.
func sessionProof(kp crypto.Keypair, identity entity.Entity, role, channel string, declarations hash.Hash, binding []byte) (entity.Entity, entity.Entity, error) {
	proof, err := types.SessionProofData{Role: role, PeerID: string(kp.PeerID()), Channel: channel, Declarations: &declarations, Binding: binding}.ToEntity()
	if err != nil {
		return entity.Entity{}, entity.Entity{}, err
	}
	sig, err := types.SignatureData{
		Target:    proof.ContentHash,
		Signer:    identity.ContentHash,
		Algorithm: crypto.KeyTypeString(kp.KeyType),
		Signature: kp.Sign(proof.ContentHash.Bytes()),
	}.ToEntity()
	if err != nil {
		return entity.Entity{}, entity.Entity{}, err
	}
	return proof, sig, nil
}

// SessionHelloEnvelope is the responder's first frame on a session: its
// hello as the root, and in `included` its system/peer, its session-proof
// (role "responder") and the signature over it. Not an EXECUTE; no response.
func (h *ConnectHandler) SessionHelloEnvelope(channel string, binding []byte) (entity.Envelope, error) {
	skew := capability.Skew()
	hello, err := types.SessionHelloData{
		PeerID:      string(h.localPeerID),
		Protocols:   h.protocols,
		Timestamp:   uint64(time.Now().UnixMilli()),
		HashFormats: h.advertisedHashFormats,
		KeyTypes:    h.advertisedKeyTypes,
		SkewMs:      &skew,
		OnceMaxMs:   h.OnceMaxMs,
	}.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	proof, sig, err := sessionProof(h.localKeypair, h.localIdentity, types.SessionRoleResponder, channel, hello.ContentHash, binding)
	if err != nil {
		return entity.Envelope{}, err
	}
	return entity.NewEnvelope(hello, map[hash.Hash]entity.Entity{
		h.localIdentity.ContentHash: h.localIdentity,
		proof.ContentHash:           proof,
		sig.ContentHash:             sig,
	}), nil
}

// SessionHello is what an initiator learned from a verified responder hello.
type SessionHello struct {
	Hello    types.SessionHelloData
	PeerID   crypto.PeerID
	Identity entity.Entity
}

// findProof returns the one session-proof in included, decoded.
func findProof(included map[hash.Hash]entity.Entity) (entity.Entity, types.SessionProofData, bool) {
	var found entity.Entity
	n := 0
	for h, e := range included {
		if e.Type == types.TypeSessionProof && e.ContentHash == h {
			found, n = e, n+1
		}
	}
	if n != 1 {
		return entity.Entity{}, types.SessionProofData{}, false
	}
	var pd types.SessionProofData
	if ecf.Decode(found.Data, &pd) != nil {
		return entity.Entity{}, types.SessionProofData{}, false
	}
	return found, pd, true
}

// proofSignedBy reports whether a signature in included over proof by signer
// verifies against key.
func proofSignedBy(included map[hash.Hash]entity.Entity, proof hash.Hash, signer hash.Hash, kt byte, key []byte) bool {
	for _, e := range included {
		if e.Type != types.TypeSignature {
			continue
		}
		sd, err := types.SignatureDataFromEntity(e)
		if err != nil || sd.Target != proof || sd.Signer != signer {
			continue
		}
		if crypto.Verify(kt, key, proof.Bytes(), sd.Signature) {
			return true
		}
	}
	return false
}

// VerifySessionHello is the initiator's check of the responder's first frame
// (§4.7 as amended by S-2), in the pinned order: the root is a hello; the
// proof's peer_id is the dialed peer (dialed == "" is a discovery dial — the
// caller then decides whether to trust the identity before sending anything);
// the included system/peer derives to that peer_id;
// its key_type is one this peer verifies; the proof's role is "responder" and
// its binding is our h; the signature's signer is that system/peer and it
// verifies; and the hello's peer_id equals the proof's and is canonical.
func VerifySessionHello(env entity.Envelope, dialed crypto.PeerID, channel string, binding []byte) (SessionHello, error) {
	fail := func(f string, a ...any) (SessionHello, error) {
		return SessionHello{}, fmt.Errorf("%w: "+f, append([]any{ErrSessionHello}, a...)...)
	}
	if env.Root.Type != types.TypeHello {
		return fail("first frame's root is %q, not a hello", env.Root.Type)
	}
	if err := entity.VerifyIncludedKeyBinding(env.Included); err != nil {
		return fail("included: %v", err)
	}
	proof, pd, ok := findProof(env.Included)
	if !ok {
		return fail("no single session-proof in included")
	}
	if dialed != "" && pd.PeerID != string(dialed) {
		return fail("the proof names %s, not the dialed peer %s", pd.PeerID, dialed)
	}
	var peerEnt entity.Entity
	var peerData types.PeerData
	found := false
	for _, e := range env.Included {
		if e.Type != types.TypePeer {
			continue
		}
		d, err := types.PeerDataFromEntity(e)
		if err != nil {
			continue
		}
		kt, ok := d.KeyTypeByte()
		if !ok {
			continue
		}
		if pid, err := crypto.PeerIDFromPublicKey(d.PublicKey, kt); err == nil && string(pid) == pd.PeerID {
			peerEnt, peerData, found = e, d, true
			break
		}
	}
	if !found {
		return fail("no included system/peer derives to the proof's peer_id")
	}
	kt, ok := peerData.KeyTypeByte()
	if !ok || (kt != crypto.KeyTypeEd25519 && kt != crypto.KeyTypeEd448) {
		return fail("the responder's key_type %q is not one this peer verifies", peerData.KeyType)
	}
	if pd.Role != types.SessionRoleResponder || !bytes.Equal(pd.Binding, binding) {
		return fail("the proof's role is %q or its binding is not this session's h", pd.Role)
	}
	if !proofChannelHolds(pd, channel) {
		return fail("the proof names channel %q, and this session runs over %q; over a binding that is not secure it must name one (K-1)", pd.Channel, channel)
	}
	if !proofDeclarationsHold(pd, env.Root, channel) {
		return fail("the proof names no declarations over %q, or not the hello it arrived with (K-2)", channel)
	}
	if !proofSignedBy(env.Included, proof.ContentHash, peerEnt.ContentHash, kt, peerData.PublicKey) {
		return fail("no signature by the responder's system/peer over its proof verifies")
	}
	hello, err := sessionHelloData(env.Root)
	if err != nil {
		return fail("hello does not decode: %v", err)
	}
	if hello.PeerID != pd.PeerID || !crypto.IsCanonicalPeerID(crypto.PeerID(hello.PeerID)) {
		return fail("the hello's peer_id %q is not the proof's, or is not canonical", hello.PeerID)
	}
	return SessionHello{Hello: hello, PeerID: crypto.PeerID(pd.PeerID), Identity: peerEnt}, nil
}

func sessionHelloData(e entity.Entity) (types.SessionHelloData, error) {
	var d types.SessionHelloData
	err := ecf.Decode(e.Data, &d)
	return d, err
}

// NewRequestID is a fresh request_id: random, so it never collides with
// another outstanding on the connection (§6.11 (b) correlation).
func NewRequestID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// CreateSessionAuthenticate is the initiator's authenticate on a session: an
// EXECUTE on system/protocol/connect with no author and no capability (the
// session's own operation, S-12), whose params are its identity and
// declarations and whose included carries its session-proof (role
// "initiator") and the signature over it. extra is added to included — the
// S-4 grant's token, signature and granter identity.
func CreateSessionAuthenticate(kp crypto.Keypair, remote crypto.PeerID, channel string, binding []byte, hashFormats, keyTypes []string, grant *types.CapabilityGrantData, extra map[hash.Hash]entity.Entity) (entity.Envelope, error) {
	identity, err := kp.IdentityEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	params, err := types.SessionAuthenticateData{
		PeerID:      string(kp.PeerID()),
		PublicKey:   kp.PublicKeyBytes(),
		KeyType:     crypto.KeyTypeString(kp.KeyType),
		Protocols:   []string{"entity-core/1.0"},
		Timestamp:   uint64(time.Now().UnixMilli()),
		HashFormats: hashFormats,
		KeyTypes:    keyTypes,
		Grant:       grant,
	}.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	proof, sig, err := sessionProof(kp, identity, types.SessionRoleInitiator, channel, params.ContentHash, binding)
	if err != nil {
		return entity.Envelope{}, err
	}
	raw, err := ecf.Encode(params)
	if err != nil {
		return entity.Envelope{}, err
	}
	exec, err := types.ExecuteData{
		RequestID: NewRequestID(),
		URI:       connectPath, // §4.3: peer-relative during setup
		Operation: "authenticate",
		Params:    cbor.RawMessage(raw),
	}.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	inc := map[hash.Hash]entity.Entity{identity.ContentHash: identity, proof.ContentHash: proof, sig.ContentHash: sig}
	for h, e := range extra {
		inc[h] = e
	}
	return entity.NewEnvelope(exec, inc), nil
}

// handleSessionAuthenticate is the responder's authenticate on a session
// (§4.6 as amended by S-2): step 0 declarations (and the peer_id's
// structure), step 1 session binding, step 2 proof of possession, step 3
// identity binding, step 4 revocation; then the grant.
func (h *ConnectHandler) handleSessionAuthenticate(req *handler.Request, cs *ConnectionState) (*handler.Response, error) {
	var ad types.SessionAuthenticateData
	if err := ecf.Decode(req.Params.Data, &ad); err != nil {
		return handler.NewErrorResponse(400, "invalid_request", "authenticate params do not decode (§4.7 step 4, §3.8)")
	}
	claimed := crypto.PeerID(ad.PeerID)
	if ad.PeerID == "" || !crypto.DecodesAsPeerID(claimed) {
		return handler.NewErrorResponse(400, "invalid_request",
			"authenticate.peer_id is absent or does not decode as a peer-id (§4.7 step 4, §7.4 decode_peer_id)")
	}
	// Step 0 — declarations.
	if len(ad.Protocols) == 0 {
		return handler.NewErrorResponse(400, "invalid_request", "authenticate.protocols is required and must be non-empty (§4.5, S-2 step 0)")
	}
	if !anyInBoth(ad.Protocols, h.protocols) {
		return handler.NewErrorResponse(400, "incompatible_protocol",
			fmt.Sprintf("no common protocol version: initiator=%v responder=%v (§4.5)", ad.Protocols, h.protocols))
	}
	formats := ad.HashFormats
	if len(formats) == 0 {
		formats = []string{"ecfv1-sha256"}
	}
	active := firstMatchInOrder(formats, h.advertisedHashFormats)
	activeAlg, ok := hashFormatStringToAlgorithm(active)
	if active == "" || !ok {
		return handler.NewErrorResponse(400, "incompatible_hash_format",
			fmt.Sprintf("no common content_hash_format: initiator=%v responder=%v (§4.5)", formats, h.advertisedHashFormats))
	}
	dec, err := claimed.Decode()
	if err != nil {
		return handler.NewErrorResponse(400, "unsupported_key_type", "authenticate peer_id names an unallocated key_type/hash_type (§4.6 step 0)")
	}
	canonHT, chErr := crypto.CanonicalHashType(dec.KeyType)
	if (dec.KeyType != crypto.KeyTypeEd25519 && dec.KeyType != crypto.KeyTypeEd448) || chErr != nil ||
		dec.HashType != canonHT || !crypto.InDeclaredForm(dec.KeyType, dec.HashType, dec.Digest) {
		return handler.NewErrorResponse(400, "unsupported_key_type",
			fmt.Sprintf("the initiator's key_type 0x%02x is not one this peer verifies, or its peer_id is not in the canonical form (§4.6 step 0)", dec.KeyType))
	}
	if kt, ok := crypto.KeyTypeByte(ad.KeyType); !ok || kt != dec.KeyType {
		return handler.NewErrorResponse(400, "unsupported_key_type",
			fmt.Sprintf("authenticate.key_type %q is not the peer_id's key_type (§4.6 step 0)", ad.KeyType))
	}
	theirKeyTypes := ad.KeyTypes
	if len(theirKeyTypes) == 0 {
		theirKeyTypes = []string{"ed25519"}
	}
	if own := crypto.KeyTypeString(h.localKeypair.KeyType); !containsString(theirKeyTypes, own) {
		return handler.NewErrorResponse(400, "unsupported_key_type",
			fmt.Sprintf("the responder's own key_type %q is not in the initiator's key_types %v (§4.5)", own, theirKeyTypes))
	}
	// Step 1 — session binding.
	proof, pd, ok := findProof(req.Context.Included)
	if !ok || pd.Role != types.SessionRoleInitiator || pd.PeerID != ad.PeerID || !bytes.Equal(pd.Binding, cs.SessionBinding) {
		return handler.NewErrorResponse(401, "authentication_failed",
			"the session-proof is absent, or its role, peer_id or binding is not this session's initiator (S-2 step 1)")
	}
	if !proofChannelHolds(pd, cs.SessionChannel) {
		return handler.NewErrorResponse(401, "authentication_failed",
			fmt.Sprintf("the session-proof names channel %q, and this session runs over %q; over a binding that is not secure it must name one (K-1, step 1)", pd.Channel, cs.SessionChannel))
	}
	if !proofDeclarationsHold(pd, req.Params, cs.SessionChannel) {
		return handler.NewErrorResponse(401, "authentication_failed",
			"the session-proof names no declarations over a binding that is not secure, or not the authenticate it arrived with (K-2, step 1)")
	}
	// Step 2 — proof of possession: the signer is the identity built from
	// {public_key, key_type}, and the signature over the proof verifies.
	identity, err := types.PeerData{PublicKey: ad.PublicKey, KeyType: ad.KeyType}.ToEntity()
	if err != nil {
		return handler.NewErrorResponse(401, "authentication_failed", "authenticate.public_key does not form an identity")
	}
	if !proofSignedBy(req.Context.Included, proof.ContentHash, identity.ContentHash, dec.KeyType, ad.PublicKey) {
		return handler.NewErrorResponse(401, "authentication_failed",
			"no signature over the session-proof by the identity built from authenticate.public_key verifies (S-2 step 2)")
	}
	// Step 3 — identity binding.
	if !claimed.VerifyPublicKey(ad.PublicKey) {
		return handler.NewErrorResponse(401, "identity_mismatch", "public key does not match peer_id")
	}
	cs.ActiveHashFormat = activeAlg
	if req.Context.Store != nil {
		_, _ = req.Context.Store.Put(identity)
	}
	// S-4: the initiator's grant for this peer, if it sent one. It confers
	// authority only when it is a capability the initiator granted to THIS
	// peer and signed; anything else confers nothing (and refuses nothing —
	// the initiator's floor may be empty).
	if ad.Grant != nil && !ad.Grant.Token.IsZero() {
		if capEnt, sup, err := AcceptReentryGrant(entity.Envelope{Included: grantBundle(req.Context.Included, ad.Grant.Token)}, identity.ContentHash); err == nil &&
			capEnt.ContentHash == ad.Grant.Token {
			if cd, err := types.CapabilityTokenDataFromEntity(capEnt); err == nil && cd.Grantee == h.localIdentity.ContentHash {
				cs.HeldGrant, cs.HeldGrantSupporting = &capEnt, sup
			}
		}
	}
	return h.issueConnectionGrant(req, cs, claimed, ad.PublicKey, identity.ContentHash)
}

// handleRenew is system/protocol/connect:renew (S-6): on an established
// session only, needing neither author nor capability, it returns what the
// authenticate exchange would deliver now — the granter's CURRENT grant for
// the session's identity under its current policy.
func (h *ConnectHandler) handleRenew(req *handler.Request, cs *ConnectionState) (*handler.Response, error) {
	if cs == nil || !cs.Completed || cs.RemoteIdentityHash.IsZero() {
		return nil, fmt.Errorf("renew before establishment: nothing is answered (S-2)")
	}
	if h.renewAdmit != nil && !h.renewAdmit(cs.ObservedAddress) {
		return handler.NewErrorResponse(429, "rate_limited", "renew counts against the handshake rate (§4.10(h), S-6)")
	}
	var pub []byte
	if req.Context.Store != nil {
		if e, ok := req.Context.Store.Get(cs.RemoteIdentityHash); ok {
			if d, err := types.PeerDataFromEntity(e); err == nil {
				pub = d.PublicKey
			}
		}
	}
	return h.issueConnectionGrant(req, cs, cs.RemotePeerID, pub, cs.RemoteIdentityHash)
}

// grantBundle is the authenticate's included with every capability token but
// the granted one removed, so AcceptReentryGrant sees exactly one.
func grantBundle(included map[hash.Hash]entity.Entity, token hash.Hash) map[hash.Hash]entity.Entity {
	out := make(map[hash.Hash]entity.Entity, len(included))
	for h, e := range included {
		if e.Type == types.TypeCapToken && h != token {
			continue
		}
		out[h] = e
	}
	return out
}
