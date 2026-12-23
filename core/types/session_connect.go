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
	// SessionRoleRenew is a connect:renew's proof (core -E E1): it keeps a
	// renew proof from being read as an authenticate proof, and the reverse.
	SessionRoleRenew = "renew"
)

// SessionProofData is system/protocol/connect/session-proof: signed by its
// peer's identity key over its content hash. It cannot be reflected (role),
// replayed on another session (binding) or claimed by another key (peer_id),
// and it names the channel binding its binding value came from (channel,
// keystone K-1: the signature does not rest on two bindings' values never
// colliding).
//
// Channel is K-1 and Declarations is K-2 (core §3.8, 0.8.3.27): both are
// required. Channel names the binding the binding value came from; a proof
// naming another, or none, is refused. Declarations is the content hash of the
// declaration entity the proof travels with — the responder's hello, the
// initiator's authenticate params — so no binding can alter them; a proof
// naming other declarations, or none, is refused.
type SessionProofData struct {
	Role         string    `cbor:"role"`
	PeerID       string    `cbor:"peer_id"`
	Channel      string    `cbor:"channel"`
	Declarations hash.Hash `cbor:"declarations"`
	Binding      []byte    `cbor:"binding"`
}

// ToEntity authors the proof at the floor (§4.5a item 1b: the responder's
// first frame and authenticate cross before a format is negotiated).
func (d SessionProofData) ToEntity() (entity.Entity, error) {
	return d.ToEntityFormat(hash.AlgorithmSHA256)
}

// ToEntityFormat authors the proof under format: a renew's proof crosses
// after negotiation, under the session's active format (§4.5a item 1).
func (d SessionProofData) ToEntityFormat(format byte) (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntityFormat(format, TypeSessionProof, cbor.RawMessage(raw))
}

// TypeRenew is connect:renew's params (core -E E1, §3.8).
const TypeRenew = "system/protocol/connect/renew"

// RenewData is system/protocol/connect/renew: the handshake token the renew
// replaces — the one the granter last delivered to this identity, or
// ZERO_HASH when it has delivered none. The zero Hash encodes as ZERO_HASH's
// one spelling (§1.2).
type RenewData struct {
	Replaces hash.Hash `cbor:"replaces"`
}

// ToEntityFormat authors the renew params under the session's active format.
func (d RenewData) ToEntityFormat(format byte) (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntityFormat(format, TypeRenew, cbor.RawMessage(raw))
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
