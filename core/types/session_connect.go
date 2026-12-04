package types

import (
	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
)

// The connect entities of a session-mode connection (core post-0.8.3.25 S-2,
// rev 3–5). They share the landed type names of hello and authenticate and
// replace their shapes: no nonce (a session's freshness is its binding h),
// and every declaration crosses inside the session, so the identity proofs
// sign the binding and nothing else.
//
// They are not in the type registry: the registry serves the landed
// definitions, and session mode is off by default until the fold.

// TypeSessionProof is a peer's proof of its key over one session.
const TypeSessionProof = "system/protocol/connect/session-proof"

// Session-proof roles.
const (
	SessionRoleInitiator = "initiator"
	SessionRoleResponder = "responder"
)

// SessionProofData is system/protocol/connect/session-proof: signed by its
// peer's identity key over its content hash. It cannot be reflected (role),
// replayed on another session (binding) or claimed by another key (peer_id),
// and it names the channel binding its binding value came from (channel,
// keystone K-1: the signature does not rest on two bindings' values never
// colliding).
//
// Channel is the channel proposal's §3 field. A peer emits it always. A proof
// naming a binding other than the session's is refused; one that omits it is
// accepted for now, because rust has not built it (py CH-PY-1: carry the
// mismatch row before enforcing absence). omitempty here is that tolerance on
// decode, not a license to omit it on encode.
//
// Declarations is K-2 (channel DRAFT 3): the content hash of the declaration
// entity the proof travels with — the responder's hello, the initiator's
// authenticate params — so no binding can alter them. Same two steps: always
// emitted, a mismatch refused, absence tolerated until the cohort builds it.
type SessionProofData struct {
	Role         string     `cbor:"role"`
	PeerID       string     `cbor:"peer_id"`
	Channel      string     `cbor:"channel,omitempty"`
	Declarations *hash.Hash `cbor:"declarations,omitempty"`
	Binding      []byte     `cbor:"binding"`
}

// ToEntity authors the proof at the floor (§4.5a item 1a: connect frames are
// floor-authored).
func (d SessionProofData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntityFormat(hash.AlgorithmSHA256, TypeSessionProof, cbor.RawMessage(raw))
}

// SessionHelloData is the responder's declaration, the root of its first
// frame on a session (S-2). It is not an EXECUTE and has no response.
type SessionHelloData struct {
	PeerID      string   `cbor:"peer_id"`
	Protocols   []string `cbor:"protocols"`
	Timestamp   uint64   `cbor:"timestamp"`
	HashFormats []string `cbor:"hash_formats,omitempty"`
	KeyTypes    []string `cbor:"key_types,omitempty"`
	// SkewMs is the responder's declared S (§5.5, S-8), optional.
	SkewMs *uint64 `cbor:"skew_ms,omitempty"`
	// OnceMaxMs, present, declares that this peer offers once, and is the
	// longest expires_at − now it accepts for a once request
	// (carried-request DRAFT 2 §6 item 7). The session proof covers it (K-2).
	OnceMaxMs *uint64 `cbor:"once_max_ms,omitempty"`
}

// ToEntity authors the hello at the floor.
func (d SessionHelloData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntityFormat(hash.AlgorithmSHA256, TypeHello, cbor.RawMessage(raw))
}

// SessionAuthenticateData is the initiator's identity and declarations: the
// params of its authenticate EXECUTE on a session (S-2). Grant is the
// initiator's initial capability for the responder (S-4).
type SessionAuthenticateData struct {
	PeerID      string               `cbor:"peer_id"`
	PublicKey   []byte               `cbor:"public_key"`
	KeyType     string               `cbor:"key_type"`
	Protocols   []string             `cbor:"protocols"`
	Timestamp   uint64               `cbor:"timestamp"`
	HashFormats []string             `cbor:"hash_formats,omitempty"`
	KeyTypes    []string             `cbor:"key_types,omitempty"`
	Grant       *CapabilityGrantData `cbor:"grant,omitempty"`
	// OnceMaxMs is the initiator's once declaration (§6 item 7): the
	// session is symmetric. go's initiator does not offer once, so it
	// never sets it.
	OnceMaxMs *uint64 `cbor:"once_max_ms,omitempty"`
}

// ToEntity authors the authenticate params at the floor.
func (d SessionAuthenticateData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntityFormat(hash.AlgorithmSHA256, TypeAuthenticate, cbor.RawMessage(raw))
}
