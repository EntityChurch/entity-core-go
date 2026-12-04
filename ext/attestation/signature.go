package attestation

import (
	"fmt"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// FindSignatureBySigner returns signer's signature over target, looked up at
// the V7 invariant pointer /{signer_peer_id}/system/signature/{target_hex}
// (EXTENSION-ATTESTATION §4.0). Signer is the content_hash of a system/peer
// entity; the peer_id is recovered from that entity.
//
// What is at the pointer is returned only when it passes core §3.5's read
// recipe (capability.IsSignatureBy): its bytes verify over target under
// signer's key, dispatched from key_type. No field of the entity is compared,
// its type included (post-0.8.3.30 C DRAFT 7 item 2). Anything else there is
// "not found here" and the result is false (PROPOSAL-A-READER-THAT-DOES-NOT-
// FIND-A-SIGNATURE-ASKS-FOR-IT item 1, F178): P's genuine signature over X,
// put at P's pointer for T, is not P's signature over T. Inside a request the
// pointer reads through the request overlay, which holds the signatures
// `included` carries that are located by their type, target and signer and
// verify, so a carried signature is found before a stored one; a carried
// relabel is not located (F188).
func FindSignatureBySigner(
	cs store.ContentStore,
	li store.LocationIndex,
	target hash.Hash,
	signer hash.Hash,
) (entity.Entity, bool) {
	idEnt, ok := cs.Get(signer)
	if !ok || idEnt.Type != types.TypePeer || idEnt.ContentHash != signer {
		return entity.Entity{}, false
	}
	idData, err := types.PeerDataFromEntity(idEnt)
	if err != nil {
		return entity.Entity{}, false
	}
	// v7.65 §1.5/§3.5: peer_id derives from (public_key, key_type) — canonical
	// form per crypto.CanonicalHashType.
	ktByte, ktOK := idData.KeyTypeByte()
	if !ktOK {
		return entity.Entity{}, false
	}
	pid, err := crypto.PeerIDFromPublicKey(idData.PublicKey, ktByte)
	if err != nil {
		return entity.Entity{}, false
	}
	sigHash, ok := li.Get(types.InvariantSignaturePath(string(pid), target))
	if !ok {
		return entity.Entity{}, false
	}
	sigEnt, ok := cs.Get(sigHash)
	if !ok || !capability.IsSignatureBy(sigEnt, idEnt, target) {
		return entity.Entity{}, false
	}
	return sigEnt, true
}

// VerifyAttestationSignature is §4.1's verify_attestation_signature: att is
// verified as its attesting party's statement, by that party's kind
// (companion DRAFT 10 item 26). A system/peer is verified single-sig by the
// read recipe at its invariant pointer; a party a registered verifier claims
// (a quorum: K-of-N over the signer set in effect) by that verifier; any
// other party is not verified. A reader that passes nothing is right for a
// quorum's statement — the case a single-sig default answered "not
// verified" for, which made a quorum's revocation count for nothing and the
// cert it revoked read live.
func VerifyAttestationSignature(
	cs store.ContentStore,
	li store.LocationIndex,
	ix *Index,
	attHash hash.Hash,
	att types.AttestationData,
) bool {
	return VerifiedAs(cs, li, ix, AttestationRef{Hash: attHash, Data: att}, att.Attesting)
}

// VerifySpecificSigner verifies that target has a valid signature from
// expectedSigner specifically. Per §4.2: used by consumers for multi-sig
// topologies (dual-sig, etc.) without baking multi-sig semantics into the
// primitive. K-of-N callers (ext/quorum.VerifyKOfNSignatures) iterate the
// signer set and call this per constituent. The verification is
// FindSignatureBySigner's read recipe.
func VerifySpecificSigner(
	cs store.ContentStore,
	li store.LocationIndex,
	target hash.Hash,
	expectedSigner hash.Hash,
) bool {
	_, ok := FindSignatureBySigner(cs, li, target, expectedSigner)
	return ok
}

// loadAttestation fetches a system/attestation entity by hash from the
// content store, returning the decoded AttestationData. Returns an error if
// the entity is not present or is not an attestation.
func loadAttestation(cs store.ContentStore, h hash.Hash) (types.AttestationData, error) {
	ent, ok := cs.Get(h)
	if !ok {
		return types.AttestationData{}, fmt.Errorf("attestation not found: %s", h)
	}
	if ent.Type != types.TypeAttestation {
		return types.AttestationData{}, fmt.Errorf("not a system/attestation: %s (got %s)", h, ent.Type)
	}
	return types.AttestationDataFromEntity(ent)
}
