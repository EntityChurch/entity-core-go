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

// SignatureVerifiesAtSlot is SignatureEntityVerifiesAtSlot for the entity
// sigHash, with the entity and its signer read from cs. Core rev 3 S-10: this
// is the test a signature passes before it is bound at its invariant pointer,
// at every binding site, and the test an occupant is judged by.
func SignatureVerifiesAtSlot(cs store.ContentStore, sigHash hash.Hash, signerPeerID string, target hash.Hash) bool {
	if cs == nil {
		return false
	}
	ent, ok := cs.Get(sigHash)
	if !ok {
		return false
	}
	return SignatureEntityVerifiesAtSlot(ent, cs.Get, signerPeerID, target)
}

// SignatureEntityVerifiesAtSlot is §3.5's signature_verifies_at_slot
// (PROPOSAL-POST-0.8.3.30-A, F173/F174/F175): whether sig may occupy
// /{signerPeerID}/system/signature/{hex(target)}. Every field §7.3 does not
// sign is fixed by the slot — signer is the identity entity of a key deriving
// signerPeerID, algorithm is that key's key_type, the signature entity is
// those four fields and nothing more — and the signature verifies strictly.
// A party without the key cannot build one that passes; the keyholder can
// make more than one, since verification cannot see the nonce (keystone
// -22-a §0 item 3). resolve reads the signer's system/peer (the store, or
// the store then a key-bound included map).
func SignatureEntityVerifiesAtSlot(sig entity.Entity, resolve func(hash.Hash) (entity.Entity, bool), signerPeerID string, target hash.Hash) bool {
	if sig.Type != types.TypeSignature || resolve == nil {
		return false
	}
	sd, err := types.SignatureDataFromEntity(sig)
	if err != nil || sd.Target != target || !types.IsCanonicalSignature(sig, sd) {
		return false
	}
	signerEnt, ok := resolve(sd.Signer)
	if !ok || signerEnt.Type != types.TypePeer || signerEnt.ContentHash != sd.Signer {
		return false
	}
	id, err := types.PeerDataFromEntity(signerEnt)
	if err != nil || !types.IsFloorIdentity(signerEnt, id) { // F173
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
	if sd.Algorithm != id.KeyType { // F174: absent is not the key_type either
		return false
	}
	return crypto.Verify(kt, id.PublicKey, sd.Target.Bytes(), sd.Signature) // F175: strict
}

// IsSignatureBy is §3.5's read recipe for "did signer sign target", applied
// to an entity a reader found: sig is a system/signature whose target is
// target and whose signer is signerIdentity's hash, signerIdentity is the
// identity entity of its own (public_key, key_type), and the signature
// verifies under that key, dispatched on key_type (§7.3). False means the
// signature was not found in sig — never that signer did not sign target.
//
// A reader runs it on whatever it read at a pointer. It does not lean on the
// write side having refused a non-verifying entity there:
// PROPOSAL-POST-0.8.3.30-C removes that refusal, and a reader that trusted it
// would hand out whatever a covered write had put there.
func IsSignatureBy(sig, signerIdentity entity.Entity, target hash.Hash) bool {
	if sig.Type != types.TypeSignature || signerIdentity.Type != types.TypePeer {
		return false
	}
	sd, err := types.SignatureDataFromEntity(sig)
	if err != nil || sd.Target != target || sd.Signer != signerIdentity.ContentHash {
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

// IsSignatureByPeer is IsSignatureBy for a reader that knows the signer by
// peer_id: sig's signer is resolved through resolve and must derive
// signerPeerID from its (public_key, key_type).
func IsSignatureByPeer(sig entity.Entity, resolve func(hash.Hash) (entity.Entity, bool), signerPeerID string, target hash.Hash) bool {
	if sig.Type != types.TypeSignature || resolve == nil {
		return false
	}
	sd, err := types.SignatureDataFromEntity(sig)
	if err != nil {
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
