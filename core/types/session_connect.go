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
// replayed on another session (binding) or claimed by another key (peer_id).
type SessionProofData struct {
	Role    string `cbor:"role"`
	PeerID  string `cbor:"peer_id"`
	Binding []byte `cbor:"binding"`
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

// FreshnessData is system/protocol/connect/freshness: the receiver's declared
// request-freshness bounds (§5.2, S-5).
type FreshnessData struct {
	WindowMs    uint64 `cbor:"window_ms"`
	MaxWindowMs uint64 `cbor:"max_window_ms"`
	SkewMs      uint64 `cbor:"skew_ms"`
}

// SessionHelloData is the responder's declaration, the root of its first
// frame on a session (S-2). It is not an EXECUTE and has no response.
type SessionHelloData struct {
	PeerID      string         `cbor:"peer_id"`
	Protocols   []string       `cbor:"protocols"`
	Timestamp   uint64         `cbor:"timestamp"`
	HashFormats []string       `cbor:"hash_formats,omitempty"`
	KeyTypes    []string       `cbor:"key_types,omitempty"`
	Freshness   *FreshnessData `cbor:"freshness,omitempty"`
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
}

// ToEntity authors the authenticate params at the floor.
func (d SessionAuthenticateData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntityFormat(hash.AlgorithmSHA256, TypeAuthenticate, cbor.RawMessage(raw))
}
