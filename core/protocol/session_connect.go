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
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// The connect exchange of a session-mode connection (core post-0.8.3.25 S-2):
// after the handshake the responder sends its hello as its first frame, with
// a proof of its key over the session's binding h; the initiator checks it,
// then sends authenticate with its own proof. Neither proof signs a hello or
// a list — every declaration crosses inside the session, under keys only the
// two proven peers hold. There is no nonce: h is unique per session.

// proofChannelHolds is K-1's check on a session proof's channel (§3.8, §4.6
// step 1): the proof names the binding the session runs over. A proof that
// names another, or none, is refused on every binding.
func proofChannelHolds(pd types.SessionProofData, channel string) bool {
	return pd.Channel != "" && pd.Channel == channel
}

// proofDeclarationsHold is K-2's check: the proof names the declaration entity
// it arrived with, hashed as the proof's own hash is (§4.5a, the floor) from
// its type and data — never the carried content_hash. A proof that names none
// is refused on every binding.
func proofDeclarationsHold(pd types.SessionProofData, declared entity.Entity) bool {
	if pd.Declarations.IsZero() {
		return false
	}
	h, err := entity.NewEntityFormat(hash.AlgorithmSHA256, declared.Type, declared.Data)
	return err == nil && h.ContentHash == pd.Declarations
}

// ErrSessionHello is an initiator's refusal of the responder's first frame.
// Any failure ends the session with no frame (§4.7).
var ErrSessionHello = errors.New("session hello refused")

// sessionProof builds kp's proof for role over the binding value of the
// channel binding named channel (K-1), covering the declaration entity it is
// sent with (K-2), and its signature.
func sessionProof(kp crypto.Keypair, identity entity.Entity, role, channel string, declarations hash.Hash, binding []byte) (entity.Entity, entity.Entity, error) {
	proof, err := types.SessionProofData{Role: role, PeerID: string(kp.PeerID()), Channel: channel, Declarations: declarations, Binding: binding}.ToEntity()
	if err != nil {
		return entity.Entity{}, entity.Entity{}, err
	}
	sig, err := types.SignatureData{
		Target: proof.ContentHash,
		Signer: identity.ContentHash,

		Signature: kp.Sign(proof.ContentHash.Bytes()),
	}.ToEntityFormat(hash.AlgorithmSHA256) // §4.5a item 1b: no format is negotiated yet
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
	}.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	proof, sig, err := sessionProof(h.localKeypair, h.localIdentity, types.SessionRoleResponder, channel, hello.ContentHash, binding)
	if err != nil {
		return entity.Envelope{}, err
	}
	included := map[hash.Hash]entity.Entity{
		h.localIdentity.ContentHash: h.localIdentity,
		proof.ContentHash:           proof,
		sig.ContentHash:             sig,
	}
	if h.HelloIncluded != nil {
		for _, e := range h.HelloIncluded(proof) {
			included[e.ContentHash] = e
		}
	}
	return entity.NewEnvelope(hello, included), nil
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
// the proof's role is "responder" and its binding is our h; and a signature
// over the proof by an included system/peer that derives to that peer_id, of
// a key_type this peer verifies, verifies (any candidate, F160); and the
// hello's peer_id equals the proof's and is canonical.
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
	if pd.Role != types.SessionRoleResponder || !bytes.Equal(pd.Binding, binding) {
		return fail("the proof's role is %q or its binding is not this session's h", pd.Role)
	}
	if !proofChannelHolds(pd, channel) {
		return fail("the proof names channel %q, and this session runs over %q (K-1)", pd.Channel, channel)
	}
	if !proofDeclarationsHold(pd, env.Root) {
		return fail("the proof names no declarations, or not the hello it arrived with (K-2)")
	}
	// The responder's identity and its signature are one check over every
	// candidate (§5.2 signature_verifies; post-0.8.3.29 F160, §4.7): any
	// included system/peer that derives to the proof's peer_id, of a key_type
	// this peer verifies, with a signature over the proof that verifies, is
	// the responder. Two system/peer entities derive to one peer_id when one
	// carries an extra data member (decoded and ignored), so they differ by
	// content hash; a signature names one hash. Until 2026-10-19 this took the
	// first deriving entity in map order and judged only it, so a decoy that
	// sorts first ended the handshake every time.
	//
	// post-0.8.3.29 DRAFT 3 (F170): the candidate is the identity entity —
	// the one whose content hash is the floor hash of its own {public_key,
	// key_type} (§4.5a item 1a, [derive-to-meet]). A system/peer with a
	// further data member derives the same peer_id under another hash and is
	// not the identity, even when a signature by it over the proof verifies;
	// keeping it discards every later response, which is signed under the
	// honest hash. At most one candidate per key qualifies, so map order no
	// longer decides which entity this session keeps.
	var peerEnt entity.Entity
	derives, verifiable := false, false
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
		if pid, err := crypto.PeerIDFromPublicKey(d.PublicKey, kt); err != nil || string(pid) != pd.PeerID {
			continue
		}
		derives = true
		if kt != crypto.KeyTypeEd25519 && kt != crypto.KeyTypeEd448 {
			continue
		}
		verifiable = true
		if !types.IsFloorIdentity(e, d) {
			continue
		}
		if proofSignedBy(env.Included, proof.ContentHash, e.ContentHash, kt, d.PublicKey) {
			peerEnt = e
			break
		}
	}
	switch {
	case !derives:
		return fail("no included system/peer derives to the proof's peer_id")
	case !verifiable:
		return fail("the responder's key_type is not one this peer verifies")
	case peerEnt.Type == "":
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

// SendableRequestID is the sender's half of D-8 (amendment
// PROPOSAL-POST-0.8.3.28): a request is never sent with the empty string as
// its request_id, because the empty string is what a refusal that read no
// request_id carries.
func SendableRequestID(requestID string) error {
	if requestID == "" {
		return errors.New("request_id is empty: a sender never writes the empty string, which a refusal that read none carries (D-8)")
	}
	return nil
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
	}.ToEntityFormat(hash.AlgorithmSHA256) // §4.5a item 1b: authenticate crosses before a format is negotiated
	if err != nil {
		return entity.Envelope{}, err
	}
	inc := map[hash.Hash]entity.Entity{identity.ContentHash: identity, proof.ContentHash: proof, sig.ContentHash: sig}
	for h, e := range extra {
		inc[h] = e
	}
	return entity.NewEnvelope(exec, inc), nil
}

// CreateSessionRenew is a connect:renew on an established session (core -E
// E1): an EXECUTE on system/protocol/connect with no author and no
// capability, whose params name the handshake token it replaces — the one
// the granter delivered to kp's identity, or the zero Hash (ZERO_HASH) when
// it holds none from that granter — and whose included carries kp's
// system/peer, its session proof (role "renew", declarations the params'
// hash) and the signature over it. A renew crosses after negotiation, so the
// EXECUTE, its params, the proof and the signature are authored under the
// session's active format; the identity entity is the floor's (§4.5a 1a).
func CreateSessionRenew(kp crypto.Keypair, channel string, binding []byte, replaces hash.Hash, format byte) (entity.Envelope, error) {
	identity, err := kp.IdentityEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	params, err := types.RenewData{Replaces: replaces}.ToEntityFormat(format)
	if err != nil {
		return entity.Envelope{}, err
	}
	proof, err := types.SessionProofData{Role: types.SessionRoleRenew, PeerID: string(kp.PeerID()), Channel: channel,
		Declarations: params.ContentHash, Binding: binding}.ToEntityFormat(format)
	if err != nil {
		return entity.Envelope{}, err
	}
	sig, err := types.SignatureData{Target: proof.ContentHash, Signer: identity.ContentHash,
		Signature: kp.Sign(proof.ContentHash.Bytes())}.ToEntityFormat(format)
	if err != nil {
		return entity.Envelope{}, err
	}
	raw, err := ecf.Encode(params)
	if err != nil {
		return entity.Envelope{}, err
	}
	exec, err := types.ExecuteData{
		RequestID: NewRequestID(),
		URI:       connectPath,
		Operation: "renew",
		Params:    cbor.RawMessage(raw),
	}.ToEntityFormat(format)
	if err != nil {
		return entity.Envelope{}, err
	}
	return entity.NewEnvelope(exec, map[hash.Hash]entity.Entity{
		identity.ContentHash: identity, proof.ContentHash: proof, sig.ContentHash: sig,
	}), nil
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
	// grant's type_ref is system/capability/grant, a bare record {token}
	// (§3.8; NTS §2.8: a named type_ref is never wrapped). A grant written as
	// an entity envelope names no token: it is a member without its declared
	// type, refused here, never read as "no grant" (keystone G-K30-2).
	//
	// A grant whose token is ZERO_HASH is a well-formed record: nothing at
	// authenticate resolves grant.token, so it establishes and confers
	// nothing (arch ROUTING-2026-11-29-i CSF-14; the spelling is -41-A Z1's).
	// Until 2026-11-29 it was refused with the envelope shape, because both
	// decode to a zero Hash; the two are told apart here from the raw bytes.
	if ad.Grant != nil {
		switch authenticateGrantToken(req.Params.Data) {
		case grantTokenMissing:
			return handler.NewErrorResponse(400, "invalid_request",
				"authenticate.grant is not a system/capability/grant record {token} (§3.8, §4.7 step 4)")
		case grantTokenMalformed:
			return handler.NewErrorResponse(400, "invalid_request",
				"authenticate.grant.token is not a well-formed system/hash (§4.11)")
		case grantTokenZero:
			ad.Grant = nil // confers nothing
		}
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
	// -41-A Z6/Z-j: only an ABSENT hash_formats takes §4.5's default. A present
	// [] decodes to a non-nil empty slice and intersects nothing.
	formats := ad.HashFormats
	if formats == nil {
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
	if theirKeyTypes == nil { // -41-A Z6/Z-j: absent only; a present [] holds no key_type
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
			fmt.Sprintf("the session-proof names channel %q, and this session runs over %q (K-1, step 1)", pd.Channel, cs.SessionChannel))
	}
	if !proofDeclarationsHold(pd, req.Params) {
		return handler.NewErrorResponse(401, "authentication_failed",
			"the session-proof names no declarations, or not the authenticate it arrived with (K-2, step 1)")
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
		if capEnt, sup, err := AcceptGrant(grantBundle(req.Context.Included, ad.Grant.Token), ad.Grant.Token, identity.ContentHash); err == nil {
			if cd, err := types.CapabilityTokenDataFromEntity(capEnt); err == nil && cd.Grantee == h.localIdentity.ContentHash {
				cs.HeldGrant, cs.HeldGrantSupporting = &capEnt, sup
			}
		}
	}
	return h.issueConnectionGrant(req, cs, claimed, ad.PublicKey, identity.ContentHash, nil)
}

// handleRenew is system/protocol/connect:renew (S-6), proved as
// authenticate is (core -E E1, §4.6): on an established session only, with
// no author and no capability, its params a system/protocol/connect/renew and
// its included the renewer's session proof (role "renew") and the signature
// over it. Params that are not a renew are 400 invalid_request at §4.7 step
// 4, before the proof (-E Amendment 1). Then -E's order: 1 the proof binds to this session,
// 2 proof of possession, both 401 authentication_failed; then 3, under the
// session slot's lock, replaces is the token this peer last delivered to the
// identity (ZERO_HASH when none) and no marker revokes it, else 403
// capability_revoked. An expired replaces passes: expiry is what renew is
// for. A refused renew changes nothing and leaves the session established.
// What it delivers is the granter's CURRENT grant under its current policy,
// always freshly minted [MUST] (-E Amendment 1: §4.2's reuse is
// authenticate's only), so a served renew's bytes fail step 3 if presented
// again. Params, proof and signature are authored under the session's active
// format (Amendment 1 ruling 2).
func (h *ConnectHandler) handleRenew(req *handler.Request, cs *ConnectionState) (*handler.Response, error) {
	if cs == nil || !cs.Completed || cs.RemoteIdentityHash.IsZero() {
		return nil, fmt.Errorf("renew before establishment: nothing is answered (S-2)")
	}
	if h.renewAdmit != nil && !h.renewAdmit(cs.ObservedAddress) {
		return handler.NewErrorResponse(429, "rate_limited", "renew counts against the handshake rate (§4.10(h), S-6)")
	}
	if req.Context == nil || req.Context.Store == nil || req.Context.LocationIndex == nil {
		return handler.NewErrorResponse(401, "authentication_failed", "renew: no session proof can be read (-E E1 step 1)")
	}
	// §4.7 step 4 (Structure), ahead of the proof steps (-E Amendment 1
	// ruling 3): params that are not a system/protocol/connect/renew whose
	// replaces is a system/hash are 400 invalid_request.
	replaces, ok := renewReplaces(req.Params)
	if !ok {
		return handler.NewErrorResponse(400, "invalid_request",
			"renew's params are not a system/protocol/connect/renew {replaces: system/hash} (§4.7 step 4, -E E1)")
	}
	// Step 1 — session binding.
	proof, pd, ok := findProof(req.Context.Included)
	if !ok || pd.Role != types.SessionRoleRenew || pd.PeerID != string(cs.RemotePeerID) ||
		!bytes.Equal(pd.Binding, cs.SessionBinding) || !proofChannelHolds(pd, cs.SessionChannel) {
		return handler.NewErrorResponse(401, "authentication_failed",
			"the session-proof is absent, or its role, peer_id, binding or channel is not this session's renewer (-E E1 step 1)")
	}
	if !renewDeclarationsHold(pd, req.Params) {
		return handler.NewErrorResponse(401, "authentication_failed",
			"the session-proof's declarations is not the content hash of the renew's params (-E E1 step 1)")
	}
	// Step 2 — proof of possession, against the session's peer's key.
	var pub []byte
	var kt byte
	if e, ok := req.Context.Store.Get(cs.RemoteIdentityHash); ok {
		if d, err := types.PeerDataFromEntity(e); err == nil {
			pub = d.PublicKey
			kt, _ = crypto.KeyTypeByte(d.KeyType)
		}
	}
	if pub == nil || !proofSignedBy(req.Context.Included, proof.ContentHash, cs.RemoteIdentityHash, kt, pub) {
		return handler.NewErrorResponse(401, "authentication_failed",
			"no signature over the session-proof by the session's peer verifies (-E E1 step 2)")
	}
	return h.issueConnectionGrant(req, cs, cs.RemotePeerID, pub, cs.RemoteIdentityHash, &renewStep{replaces: replaces})
}

// renewStep is what a renew carries into the mint: the token its params name
// as replaced, judged under the session slot's lock (-E E1 step 3).
type renewStep struct {
	replaces hash.Hash // the zero Hash is ZERO_HASH: none delivered
}

// renewDeclarationsHold is E1 step 1's declarations test: the proof names the
// content hash of the params it arrived with. A renew crosses after
// negotiation, so the params are authored under the session's active format,
// and the hash is recomputed under the format they carry, from their type and
// data.
func renewDeclarationsHold(pd types.SessionProofData, params entity.Entity) bool {
	if pd.Declarations.IsZero() || params.Type == "" {
		return false
	}
	h, err := entity.NewEntityFormat(params.ContentHash.Algorithm, params.Type, params.Data)
	return err == nil && h.ContentHash == pd.Declarations
}

// renewReplaces reads a renew's params: a system/protocol/connect/renew whose
// replaces is a well-formed system/hash. ZERO_HASH's one spelling reads as the
// zero Hash; any other run of zeros, or a missing member, is not a renew.
func renewReplaces(params entity.Entity) (hash.Hash, bool) {
	if params.Type != types.TypeRenew {
		return hash.Hash{}, false
	}
	var m map[string]cbor.RawMessage
	if ecf.Decode(params.Data, &m) != nil {
		return hash.Hash{}, false
	}
	var b []byte
	if raw, ok := m["replaces"]; !ok || ecf.Decode(raw, &b) != nil {
		return hash.Hash{}, false
	}
	if hash.IsZeroHashWire(b) {
		return hash.Hash{}, true
	}
	r, err := hash.FromBytes(b)
	if err != nil || r.IsZero() {
		return hash.Hash{}, false
	}
	return r, true
}

// renewReplacedHolds is E1 step 3, read under the session slot's lock: the
// token replaces names is the one this peer last delivered to remote — the
// slot's minted_capability, which only a fresh mint overwrites and which
// outlives the token's expiry — or ZERO_HASH when the slot names none, and
// no revocation marker names it. It reads the slot's hash, never the token
// entity, which a peer may drop with its issuance record (§5.1).
func renewReplacedHolds(cs store.ContentStore, li store.LocationIndex, localPeerID string, remote, replaces hash.Hash) (bool, error) {
	var last hash.Hash
	if data, _, ok := loadSessionData(cs, li, localPeerID, remote); ok && data.MintedCapability != nil {
		last = data.MintedCapability.Hash
	}
	if replaces != last {
		return false, nil
	}
	if last.IsZero() {
		return true, nil
	}
	_, revoked, err := store.GetChecked(li, capability.RevocationPathFor(last))
	if err != nil {
		return false, err
	}
	return !revoked, nil
}

// grantBundle is the authenticate's included with every capability token but
// the granted one removed: what rides as the grant's supporting entities when
// this peer originates under it. Selection is AcceptGrant's, by grant.token.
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

type grantToken int

const (
	grantTokenHash      grantToken = iota // a well-formed, non-zero system/hash
	grantTokenZero                        // ZERO_HASH: well-formed, names nothing
	grantTokenMissing                     // no token, or null: not a {token} record
	grantTokenMalformed                   // a token that is not a well-formed system/hash
)

// authenticateGrantToken reads authenticate.grant.token from the raw params,
// so ZERO_HASH (0x00 + 32 zero bytes, -41-A Z1) is told apart from a grant
// with no token (an entity envelope, keystone G-K30-2) and from a malformed
// hash (h'', a short run of zeros), which a typed decode all reads as the
// zero Hash.
func authenticateGrantToken(params cbor.RawMessage) grantToken {
	var ad map[string]cbor.RawMessage
	if ecf.Decode(params, &ad) != nil {
		return grantTokenMalformed
	}
	var g map[string]cbor.RawMessage
	if ecf.Decode(ad["grant"], &g) != nil {
		return grantTokenMissing
	}
	tok, ok := g["token"]
	if !ok || (len(tok) == 1 && (tok[0] == 0xf6 || tok[0] == 0xf7)) {
		return grantTokenMissing
	}
	var b []byte
	if ecf.Decode(tok, &b) != nil {
		return grantTokenMalformed
	}
	if hash.IsZeroHashWire(b) {
		return grantTokenZero
	}
	if _, err := hash.FromBytes(b); err != nil {
		return grantTokenMalformed
	}
	return grantTokenHash
}
