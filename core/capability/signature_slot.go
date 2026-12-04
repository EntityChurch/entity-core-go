package capability

import (
	"encoding/hex"
	"strings"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// SignatureSlot parses a V7 §3.5 invariant-pointer signature path —
// /{signer_peer_id}/system/signature/{hex(target)}, or the peer-relative
// system/signature/{hex(target)} under localPeerID — into the signer's
// peer_id and the target hash. ok is false for any other path.
func SignatureSlot(path, localPeerID string) (signerPeerID string, target hash.Hash, ok bool) {
	rel, signer := path, localPeerID
	if strings.HasPrefix(path, "/") {
		parts := strings.SplitN(strings.TrimPrefix(path, "/"), "/", 2)
		if len(parts) != 2 {
			return "", hash.Hash{}, false
		}
		signer, rel = parts[0], parts[1]
	}
	const prefix = "system/signature/"
	if signer == "" || !strings.HasPrefix(rel, prefix) {
		return "", hash.Hash{}, false
	}
	raw, err := hex.DecodeString(rel[len(prefix):])
	if err != nil {
		return "", hash.Hash{}, false
	}
	h, err := hash.FromBytes(raw)
	if err != nil {
		return "", hash.Hash{}, false
	}
	return signer, h, true
}

// IsSignatureBy is §3.5's read recipe for "did signer sign target", applied
// to an entity a reader found: sig is a system/signature whose `signature`
// bytes verify over target under signerIdentity's key, dispatched on its
// key_type (§7.3), and signerIdentity is the identity entity of its own
// (public_key, key_type). False means the signature was not found in sig —
// never that signer did not sign target.
//
// The fields locate; the math judges (post-0.8.3.30 C DRAFT 7 items 2, 2a).
// No field of sig is compared, its type included (F189): `type`, `target` and
// `signer` are outside the signed bytes, so a comparison against them could
// only refuse a genuine signature (F173's relabel) and never admit a false
// one. An entity with no `signature` bytes is not a signature found here. The
// key is the expected signer's — signerIdentity, which the caller names —
// never one sig names. Verification is strict (§7.3 item 7).
//
// This is the pointer's test. In `included` a candidate is first LOCATED by
// its type, `target` and `signer` (item 2, F188), and only then judged here.
func IsSignatureBy(sig, signerIdentity entity.Entity, target hash.Hash) bool {
	if signerIdentity.Type != types.TypePeer {
		return false
	}
	sd, err := types.SignatureDataFromEntity(sig)
	if err != nil {
		return false
	}
	id, err := types.PeerDataFromEntity(signerIdentity)
	if err != nil || !types.IsFloorIdentity(signerIdentity, id) {
		return false
	}
	kt, ok := id.KeyTypeByte()
	if !ok {
		return false
	}
	return crypto.Verify(kt, id.PublicKey, target.Bytes(), sd.Signature)
}

// IsSignatureByPeer is IsSignatureBy for a reader that knows the expected
// signer by peer_id: sig's bytes verify over target under the key of the
// identity whose (public_key, key_type) derives signerPeerID.
//
// The key comes from signerPeerID itself when it is identity-form. Otherwise
// sig's `signer` field is used only to LOCATE a candidate identity through
// resolve, and the candidate counts only if it derives signerPeerID — the
// field finds a key, it never decides whose signature sig is.
func IsSignatureByPeer(sig entity.Entity, resolve func(hash.Hash) (entity.Entity, bool), signerPeerID string, target hash.Hash) bool {
	sd, err := types.SignatureDataFromEntity(sig)
	if err != nil {
		return false
	}
	if pub, kt, ok := crypto.DerivePeerFromPeerID(crypto.PeerID(signerPeerID)); ok {
		return crypto.Verify(kt, pub, target.Bytes(), sd.Signature)
	}
	if resolve == nil {
		return false
	}
	signerEnt, ok := resolve(sd.Signer)
	if !ok {
		return false
	}
	id, err := types.PeerDataFromEntity(signerEnt)
	if err != nil {
		return false
	}
	kt, ok := id.KeyTypeByte()
	if !ok {
		return false
	}
	pid, err := crypto.PeerIDFromPublicKey(id.PublicKey, kt)
	if err != nil || string(pid) != signerPeerID {
		return false
	}
	return IsSignatureBy(sig, signerEnt, target)
}

// LocalBoundSignature returns the signature at this peer's own invariant
// pointer for target — system/signature/{hex(target)}, peer-relative — when
// it is localIdentity's signature over target (IsSignatureBy). Core rev 3
// S-11: a peer that needs the signature of an entity it signed earlier READS
// it; it never re-signs a hash taken from a tree path, which would sign
// whatever another writer had bound there.
func LocalBoundSignature(cs store.ContentStore, li store.LocationIndex, target hash.Hash, localIdentity entity.Entity) (entity.Entity, bool) {
	if cs == nil || li == nil {
		return entity.Entity{}, false
	}
	sigHash, ok := li.Get(types.LocalSignaturePath(target))
	if !ok {
		return entity.Entity{}, false
	}
	sigEnt, ok := cs.Get(sigHash)
	if !ok || !IsSignatureBy(sigEnt, localIdentity, target) {
		return entity.Entity{}, false
	}
	return sigEnt, true
}
