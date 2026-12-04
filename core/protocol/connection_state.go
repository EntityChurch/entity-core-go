package protocol

import (
	"fmt"
	"strings"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// WriteConnectionState writes the §3.13 system/connection entity for a
// remote peer at /{local}/system/connection/{remote_hex} (Amendment 12
// rung-1 ruling C: MUST at full NETWORK conformance, NOT in the §A3
// liveness floor).
//
// Written once, at establishment (status "active"), and unbound at close or
// failure (RemoveConnectionState) — B C-2: it lives as long as its session.
// data.PeerID must be the remote's Base58 peer-id.
func WriteConnectionState(
	cs store.ContentStore,
	li store.LocationIndex,
	localPeerID string,
	remoteIdentityHash hash.Hash,
	session string,
	data types.ConnectionData,
) (hash.Hash, error) {
	// Same guards as WritePeerStatus: no self-entry, and the hex path key
	// requires a resolvable remote identity hash.
	if data.PeerID == localPeerID {
		return hash.Hash{}, nil
	}
	if remoteIdentityHash.IsZero() {
		return hash.Hash{}, fmt.Errorf("WriteConnectionState: remoteIdentityHash is zero (path key required); derive via ResolveRemoteIdentityHash")
	}
	ent, err := data.ToEntity()
	if err != nil {
		return hash.Hash{}, fmt.Errorf("connection-state encode: %w", err)
	}
	h, err := cs.Put(ent)
	if err != nil {
		return hash.Hash{}, fmt.Errorf("connection-state store: %w", err)
	}
	if session == "" {
		return hash.Hash{}, fmt.Errorf("WriteConnectionState: session is empty (§3.13 keys the entity by session)")
	}
	if err := li.Set(types.ConnectionPath(localPeerID, remoteIdentityHash, session), h); err != nil {
		return hash.Hash{}, fmt.Errorf("connection-state bind: %w", err)
	}
	return h, nil
}

// RemoveConnectionState unbinds every session's connection entity for the
// remote peer at close or failure. Core post-0.8.3.25 B C-2 (ruled
// 2026-10-13): the entity lives exactly as long as its session — no closed
// entries are kept. Its callers end the peer's whole binding, so every session
// under it ends. Reports whether any entry was found.
func RemoveConnectionState(li store.LocationIndex, localPeerID string, remoteIdentityHash hash.Hash) bool {
	prefix := types.ConnectionPeerPrefix(localPeerID, remoteIdentityHash)
	found := false
	for _, le := range li.List(prefix) {
		session := strings.TrimPrefix(le.Path, prefix)
		if session == "" || strings.Contains(session, "/") {
			continue
		}
		li.Remove(le.Path)
		found = true
	}
	return found
}

// SweepConnectionState unbinds every system/connection entry under the local
// peer. Run at boot: a crash is a failure no close ran for, and B C-2 says a
// peer holds no system/connection entry at boot. Returns how many it removed.
func SweepConnectionState(li store.LocationIndex, localPeerID string) int {
	prefix := "/" + localPeerID + "/" + types.TypeConnection + "/"
	n := 0
	for _, le := range li.List(prefix) {
		li.Remove(le.Path)
		n++
	}
	return n
}
