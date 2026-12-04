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

// SignatureVerifiesAtSlot reports whether the entity sigHash, read from cs, is
// a system/signature over target whose signer resolves (in cs) to a
// system/peer deriving signerPeerID, and whose signature verifies against that
// key. Core rev 3 S-10: this is the test a signature passes before it is bound
// at its invariant pointer, at every binding site.
func SignatureVerifiesAtSlot(cs store.ContentStore, sigHash hash.Hash, signerPeerID string, target hash.Hash) bool {
	if cs == nil {
		return false
	}
	ent, ok := cs.Get(sigHash)
	if !ok || ent.Type != types.TypeSignature {
		return false
	}
	sd, err := types.SignatureDataFromEntity(ent)
	if err != nil || sd.Target != target {
		return false
	}
	signerEnt, ok := cs.Get(sd.Signer)
	if !ok || signerEnt.Type != types.TypePeer {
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
	if sd.Algorithm != "" && sd.Algorithm != id.KeyType {
		return false
	}
	return crypto.Verify(kt, id.PublicKey, sd.Target.Bytes(), sd.Signature)
}

// LocalBoundSignature returns the signature bound at this peer's own
// invariant pointer for target — system/signature/{hex(target)}, peer-relative
// — when it is a system/signature over target. Core rev 3 S-11: a peer that
// needs the signature of an entity it signed earlier READS it; it never
// re-signs a hash taken from a tree path, which would sign whatever another
// writer had bound there.
func LocalBoundSignature(cs store.ContentStore, li store.LocationIndex, target hash.Hash) (entity.Entity, bool) {
	if cs == nil || li == nil {
		return entity.Entity{}, false
	}
	sigHash, ok := li.Get(types.LocalSignaturePath(target))
	if !ok {
		return entity.Entity{}, false
	}
	sigEnt, ok := cs.Get(sigHash)
	if !ok || sigEnt.Type != types.TypeSignature {
		return entity.Entity{}, false
	}
	sd, err := types.SignatureDataFromEntity(sigEnt)
	if err != nil || sd.Target != target {
		return entity.Entity{}, false
	}
	return sigEnt, true
}
