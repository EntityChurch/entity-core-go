package types

import (
	"crypto/rand"
	"encoding/hex"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"

	"github.com/fxamacker/cbor/v2"
)

// TypeConnection is the §3.13 operational connection-state entity —
// "how am I attached right now" (transport + address diagnostics), the
// read-on-demand complement to system/peer/status's subscribe-for-liveness
// "is the peer here". Per Amendment 12 rung-1 ruling C: MUST at full NETWORK
// conformance (§12.1), NOT part of the §A3 liveness floor — a consumer of a
// floor-only peer MUST NOT assume this entity exists.
//
// Write discipline (core post-0.8.3.25 B C-2): the entity lives as long as
// its session — written at establishment (status "active"), removed at close
// or failure, never persisted, never per-activity. No closed entry exists, so
// there is no "closed" status (DRAFT 3).
const TypeConnection = "system/connection"

// Connection lifecycle values (§3.13 enum).
const (
	ConnectionStatusActive   = "active"
	ConnectionStatusDraining = "draining"
)

// ConnectionData is the system/connection entity payload (§3.13).
type ConnectionData struct {
	// PeerID is the remote peer's Base58 peer-id string.
	PeerID string `cbor:"peer_id"`
	// Transport is the substrate label: "tcp", "quic", "websocket", ….
	Transport string `cbor:"transport"`
	// Address is the remote endpoint, e.g. "192.168.1.42:4040".
	Address string `cbor:"address"`
	// Status is one of the ConnectionStatus* values.
	Status string `cbor:"status"`
	// EstablishedAt is ms since epoch at establishment.
	EstablishedAt uint64 `cbor:"established_at"`
	// Parameters carries negotiated details (protocol_version, hash_format,
	// compression, encryption) — optional.
	Parameters map[string]any `cbor:"parameters,omitempty"`
}

// ToEntity creates a system/connection entity.
func (d ConnectionData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeConnection, cbor.RawMessage(raw))
}

// ConnectionDataFromEntity decodes a system/connection entity's data.
func ConnectionDataFromEntity(e entity.Entity) (ConnectionData, error) {
	var d ConnectionData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return ConnectionData{}, err
	}
	return d, nil
}

// ConnectionPath returns the canonical connection-entity path, keyed by
// session (0.8.3.26 §3.13: two peers MAY hold more than one session):
//
//	/{local_peer_id}/system/connection/{remote_peer_id_hex}/{session}
//
// The peer segment is the lowercase hex of the remote peer's system/peer
// content_hash, as in PeerStatusPath; {session} is this peer's own identifier
// for one session (NewConnectionSession).
func ConnectionPath(localPeerID string, remoteIdentityHash hash.Hash, session string) string {
	return ConnectionPeerPrefix(localPeerID, remoteIdentityHash) + session
}

// ConnectionPeerPrefix is the prefix under which every session's connection
// entity for one remote peer is bound, trailing slash included.
func ConnectionPeerPrefix(localPeerID string, remoteIdentityHash hash.Hash) string {
	return "/" + localPeerID + "/" + TypeConnection + "/" + hex.EncodeToString(remoteIdentityHash.Bytes()) + "/"
}

// NewConnectionSession returns a fresh local identifier for one session: 64
// random bits, lowercase hex.
func NewConnectionSession() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("crypto/rand: " + err.Error())
	}
	return hex.EncodeToString(b[:])
}
