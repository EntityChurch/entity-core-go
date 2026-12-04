package capability

import (
	"encoding/hex"
	"strings"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// KeyRevoked is core rev 3 S-9's check, read wherever a key is verified: the
// key whose system/peer entity hash is `peer` is revoked when
//
//   - its own signed self-revocation is bound at system/peer/revocations/
//     {hex(peer)} (verified before it could be bound — PeerRevocationBindable),
//     whatever `at` is; or
//   - a local deny entry is bound at system/peer/deny/{hex(peer)} with no
//     `before`, or with `before` ≥ at when `at` (the created_at / issued_at of
//     the link or statement under test) is given. A deny entry that cannot be
//     read refuses everything (fail-closed).
//
// A nil index cannot answer and reports revoked.
func KeyRevoked(cs store.ContentStore, li store.LocationIndex, peer hash.Hash, at *uint64) bool {
	if li == nil {
		return true
	}
	if peer.IsZero() {
		return false
	}
	if _, ok := li.Get(types.PeerRevocationPath(peer)); ok {
		return true
	}
	dh, ok := li.Get(types.PeerDenyPath(peer))
	if !ok {
		return false
	}
	if cs == nil {
		return true
	}
	ent, ok := cs.Get(dh)
	if !ok || ent.Type != types.TypePeerDeny {
		return true
	}
	var d types.PeerDenyData
	if err := ecf.Decode(ent.Data, &d); err != nil || d.Peer != peer {
		return true
	}
	if d.Before == nil || at == nil {
		return true
	}
	return *at <= *d.Before
}

// anyKeyRevoked is S-7's any_key_revoked(link) as S-9 defines it: the link's
// grantee, or any of its granters, is a revoked key — judged at the link's
// created_at, so a deny entry's `before` reaches the request-minted tokens a
// granter cannot otherwise name.
func anyKeyRevoked(link types.CapabilityTokenData, rctx RevocationContext) bool {
	at := link.CreatedAt
	if KeyRevoked(rctx.ContentStore, rctx.LocationIndex, link.Grantee, &at) {
		return true
	}
	if g, single := link.Granter.SingleHash(); single {
		return KeyRevoked(rctx.ContentStore, rctx.LocationIndex, g, &at)
	}
	if mg, ok := link.Granter.Multi(); ok {
		for _, s := range mg.Signers {
			if KeyRevoked(rctx.ContentStore, rctx.LocationIndex, s, &at) {
				return true
			}
		}
	}
	return false
}

// IsPeerRevocationPath reports whether path names the local peer's
// self-revocation set, peer-relative or /{localPeerID}/-absolute.
func IsPeerRevocationPath(path, localPeerID string) bool {
	rel := path
	if strings.HasPrefix(rel, "/") {
		prefix := "/" + localPeerID + "/"
		if localPeerID == "" || !strings.HasPrefix(rel, prefix) {
			return false
		}
		rel = rel[len(prefix):]
	}
	return rel == types.PeerRevocationsRoot || strings.HasPrefix(rel, types.PeerRevocationsRoot+"/")
}

// PeerRevocationBindable reports whether the entity h may be bound at path
// under the self-revocation set (S-9): it is a system/peer/revocation whose
// `peer` is the path's key, and that key's own signature over it is bound at
// its invariant pointer and verifies. A revocation signed by anyone but the
// key it revokes is no revocation.
func PeerRevocationBindable(cs store.ContentStore, li store.LocationIndex, path, localPeerID string, h hash.Hash) bool {
	if cs == nil || li == nil {
		return false
	}
	rel := path
	if strings.HasPrefix(rel, "/") {
		rel = strings.TrimPrefix(rel, "/"+localPeerID+"/")
	}
	keyHex := strings.TrimPrefix(rel, types.PeerRevocationsRoot+"/")
	raw, err := hex.DecodeString(keyHex)
	if err != nil {
		return false
	}
	peer, err := hash.FromBytes(raw)
	if err != nil {
		return false
	}
	ent, ok := cs.Get(h)
	if !ok || ent.Type != types.TypePeerRevocation {
		return false
	}
	var rd types.PeerRevocationData
	if err := ecf.Decode(ent.Data, &rd); err != nil || rd.Peer != peer {
		return false
	}
	peerEnt, ok := cs.Get(peer)
	if !ok || peerEnt.Type != types.TypePeer {
		return false
	}
	pd, err := types.PeerDataFromEntity(peerEnt)
	if err != nil {
		return false
	}
	kt, ok := pd.KeyTypeByte()
	if !ok {
		return false
	}
	pid, err := crypto.PeerIDFromPublicKey(pd.PublicKey, kt)
	if err != nil {
		return false
	}
	sigHash, ok := li.Get(types.InvariantSignaturePath(string(pid), ent.ContentHash))
	if !ok {
		return false
	}
	return SignatureVerifiesAtSlot(cs, sigHash, string(pid), ent.ContentHash)
}
