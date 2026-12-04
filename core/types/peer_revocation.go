package types

import (
	"encoding/hex"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
)

// Core post-0.8.3.25 rev 3 S-9 — a peer key can be revoked (new §7.5).
const (
	// TypePeerRevocation is a key's own statement that it is revoked,
	// signed by that key.
	TypePeerRevocation = "system/peer/revocation"
	// TypePeerDeny is the operator's local refusal of a key.
	TypePeerDeny = "system/peer/deny"

	// PeerRevocationsRoot is where self-revocations are kept, grow-only,
	// at PeerRevocationsRoot/{hex(peer)}.
	PeerRevocationsRoot = "system/peer/revocations"
	// PeerDenyRoot is where the operator's deny entries live, at
	// PeerDenyRoot/{hex(peer)}.
	PeerDenyRoot = "system/peer/deny"
)

// PeerRevocationData is system/peer/revocation: `peer` is the revoked key's
// system/peer entity hash. Signed by that key; accepted only when it verifies.
type PeerRevocationData struct {
	Peer      hash.Hash `cbor:"peer"`
	RevokedAt uint64    `cbor:"revoked_at"`
	Reason    string    `cbor:"reason,omitempty"`
}

// ToEntity creates a system/peer/revocation entity.
func (d PeerRevocationData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypePeerRevocation, cbor.RawMessage(raw))
}

// PeerDenyData is system/peer/deny: a local refusal of `peer`. With `before`
// absent it refuses everything the key does; with `before` it refuses links
// and statements created (or issued) at or before it.
type PeerDenyData struct {
	Peer   hash.Hash `cbor:"peer"`
	Before *uint64   `cbor:"before,omitempty"`
}

// ToEntity creates a system/peer/deny entity.
func (d PeerDenyData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypePeerDeny, cbor.RawMessage(raw))
}

// PeerRevocationPath is where peer's self-revocation is kept.
func PeerRevocationPath(peer hash.Hash) string {
	return PeerRevocationsRoot + "/" + hex.EncodeToString(peer.Bytes())
}

// PeerDenyPath is where the deny entry for peer lives.
func PeerDenyPath(peer hash.Hash) string {
	return PeerDenyRoot + "/" + hex.EncodeToString(peer.Bytes())
}
