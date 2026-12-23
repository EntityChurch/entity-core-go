package protocol

import (
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// IdentityBindingChecker is the optional cross-cut hook by which cap-chain
// verification (V7 §5.5) consults attestation state for grantee identity-
// binding lookup, per EXTENSION-IDENTITY §12.3 / IA23.
//
// The §3.10 invariant requires structural separation: cap-chain machinery
// MUST NOT process attestations as caps; attestation validation is performed
// entirely by the implementation's own logic (typically
// VerifyKOfNSignatures / verifySingleSigAt over the local tree). The
// interface is a one-way dependency: cap-chain calls into the checker;
// the checker never delegates back to cap-chain.
//
// Returning nil means the grantee binding is recognized. Returning a non-nil
// error rejects the cap (failing closed). Implementations are typically
// deployed by the identity extension; nil is permitted (no-op, V7-only).
type IdentityBindingChecker interface {
	CheckGranteeBinding(grantee hash.Hash, env entity.Envelope) error
}

// authenticateRequest is verify_request's authentication half (steps 0–3):
// the included-map key binding, the author's identity, the signature found by
// target-matching, signer == author, and the signature over the EXECUTE's
// content hash under the author's key_type.
func authenticateRequest(env entity.Envelope) (types.ExecuteData, error) {
	// 0. Bind every included map key to the entity it addresses BEFORE any
	// authority lookup. Author identity (step 1), signature signer, capability,
	// grantee and the whole chain (step 5) all resolve BY HASH out of
	// env.Included; a mis-keyed entry is an identity/capability forgery (an
	// attacker files their own system/peer under a victim's identity hash, then
	// their own signature verifies against their own key while the peer
	// attributes it to the victim — core-rust routed 2026-09-13). Enforced here
	// as well as in VerifyChain because the author check at step 1 fires before
	// the chain walk (an author-identity forgery is an AUTHENTICATION failure,
	// hence the auth-class code), and because VerifyRequest is a standalone
	// verifier that may be reached without a prior ValidateAll.
	if err := entity.VerifyIncludedKeyBinding(env.Included); err != nil {
		return types.ExecuteData{}, fmt.Errorf("%w: %v", ecerrors.ErrAuthenticationFailed, err)
	}

	execData, err := types.ExecuteDataFromEntity(env.Root)
	if err != nil {
		return types.ExecuteData{}, fmt.Errorf("%w: invalid execute: %v", ecerrors.ErrAuthenticationFailed, err)
	}

	// 1. Find author identity.
	if execData.Author.IsZero() {
		return types.ExecuteData{}, fmt.Errorf("%w: missing author", ecerrors.ErrAuthenticationFailed)
	}
	// -41-B G4 (DRAFT 5): the author is an address the signature step
	// resolves. Under a format this peer does not run it is refused by name
	// here, never looked up and read as a miss (401).
	if !execData.Author.Runs() {
		return types.ExecuteData{}, fmt.Errorf("%w: author is under format 0x%02x", ecerrors.ErrUnsupportedContentHashFormat, execData.Author.Algorithm)
	}
	authorEntity, ok := env.FindIncluded(execData.Author)
	if !ok {
		return types.ExecuteData{}, fmt.Errorf("%w: author identity not in included", ecerrors.ErrAuthenticationFailed)
	}
	authorData, err := types.PeerDataFromEntity(authorEntity)
	if err != nil {
		return types.ExecuteData{}, fmt.Errorf("%w: invalid author identity: %v", ecerrors.ErrAuthenticationFailed, err)
	}

	// 2–3. The author's signature over the root (§5.2 step 2). Every
	// signature whose target is the root and whose signer is the author is
	// tried, and one that verifies suffices; the rest are ignored
	// (amendment PROPOSAL-POST-0.8.3.28 D-5, leaning (a)). Taking the first
	// match in map order let anyone on a binding that is not secure add a
	// second signature over the root and refuse an honest request about half
	// the time.
	// §7.3: a key_type this peer does not verify is 400 unsupported_key_type
	// where a signature under it must verify (post-0.8.4 -C row 4). An author
	// that names no key_type string is not refused for its key type: nothing
	// verifies it, so the request has no verified signer, 401 (-C Am. 9 row 69).
	if !types.NamesKeyType(authorEntity) {
		return types.ExecuteData{}, fmt.Errorf("%w: author identity names no key_type", ecerrors.ErrAuthenticationFailed)
	}
	ktByte, ktOK := authorData.KeyTypeByte()
	if !ktOK || !crypto.Verifies(ktByte) {
		return types.ExecuteData{}, fmt.Errorf("%w: author key_type %q is not one this peer verifies", ecerrors.ErrUnsupportedKeyType, authorData.KeyType)
	}
	sawOverRoot, sawByAuthor := false, false
	for _, e := range env.Included {
		if e.Type != types.TypeSignature {
			continue
		}
		sigData, err := types.SignatureDataFromEntity(e)
		if err != nil || sigData.Target != env.Root.ContentHash {
			continue
		}
		sawOverRoot = true
		if sigData.Signer != execData.Author {
			continue
		}
		sawByAuthor = true
		if crypto.Verify(ktByte, authorData.PublicKey, env.Root.ContentHash.Bytes(), sigData.Signature) {
			return execData, nil
		}
	}
	switch {
	case !sawOverRoot:
		return types.ExecuteData{}, fmt.Errorf("%w: no signature found for execute", ecerrors.ErrAuthenticationFailed)
	case !sawByAuthor:
		return types.ExecuteData{}, fmt.Errorf("%w: no signature over the execute is by its author %s", ecerrors.ErrAuthenticationFailed, execData.Author)
	default:
		return types.ExecuteData{}, fmt.Errorf("%w: signature verification failed", ecerrors.ErrAuthenticationFailed)
	}
}

// VerifyRequest verifies the integrity and authenticity of an EXECUTE envelope.
// It checks: content hashes, signature target-matching, Ed25519 signature,
// capability chain, and grantee == author.
func VerifyRequest(env entity.Envelope, localPeerID crypto.PeerID) error {
	return verifyRequest(env, localPeerID, true, nil)
}

// verifyRequest is VerifyRequest; validity=false leaves S-8's per-link
// validity to the caller, which applies it after scope (core rev 7 G-1).
func verifyRequest(env entity.Envelope, localPeerID crypto.PeerID, validity bool, afterSignature func(types.ExecuteData) error) error {
	execData, err := authenticateRequest(env)
	if err != nil {
		return err
	}
	// The step §5.2 places between the signature and the chain (carried-request
	// DRAFT 3 §3, F110: the author's deadline). nil on paths that have none.
	if afterSignature != nil {
		if err := afterSignature(execData); err != nil {
			return err
		}
	}

	// 4. Verify capability.
	if execData.Capability.IsZero() {
		return fmt.Errorf("%w: missing capability", ecerrors.ErrCapabilityDenied)
	}
	// -41-B G4: the capability is an address the chain step resolves.
	if !execData.Capability.Runs() {
		return fmt.Errorf("%w: capability is under format 0x%02x", ecerrors.ErrUnsupportedContentHashFormat, execData.Capability.Algorithm)
	}
	capEntity, ok := env.FindIncluded(execData.Capability)
	if !ok {
		return fmt.Errorf("%w: capability not in included", ecerrors.ErrCapabilityDenied)
	}
	// PR-3 / §5.2, as core rev 8 R-i orders it: the leaf `grantee` is tested
	// BY ITS BYTES before anything is resolved, and before the rest of the
	// leaf is judged (-41-C G10, G11; -41-B G4):
	//   - absent, or not a well-formed system/hash (h'00', any malformed
	//     bytes: malformed wins over the format code, §4.11), or ZERO_HASH:
	//     401 unresolvable_grantee (§5.2: "the zero hash is not one");
	//   - well-formed under a format this peer does not run: 400
	//     unsupported_content_hash_format, named (G4);
	//   - well-formed and not the author: 403 capability_denied, whatever the
	//     request carried (the self-attribution invariant);
	// and only the author's own grantee that does not resolve to a
	// system/peer is 401. Revisions before 8 resolved first, which under
	// request scoping made the code depend on what a party happened to carry
	// (py SA-PY-81). Before -41-C G10 an h'00' grantee failed the leaf's
	// decode and answered 403.
	grantee, gerr := leafGrantee(capEntity)
	if errors.Is(gerr, errLeafNotAMap) {
		return fmt.Errorf("%w: invalid capability: %v", ecerrors.ErrCapabilityDenied, gerr)
	}
	if gerr != nil {
		return fmt.Errorf("%w: leaf cap %s: %v", ecerrors.ErrUnresolvableGrantee, capEntity.ContentHash, gerr)
	}
	if grantee.IsZero() {
		return fmt.Errorf("%w: leaf cap %s has no grantee", ecerrors.ErrUnresolvableGrantee, capEntity.ContentHash)
	}
	if !grantee.Runs() {
		return fmt.Errorf("%w: leaf cap %s grantee is under format 0x%02x", ecerrors.ErrUnsupportedContentHashFormat, capEntity.ContentHash, grantee.Algorithm)
	}
	if grantee != execData.Author {
		return fmt.Errorf("%w: grantee %s != author %s", ecerrors.ErrCapabilityDenied, grantee, execData.Author)
	}
	// The grantee read from the leaf's bytes, not a decode of the whole
	// token: a token whose other members do not decode is the chain step's
	// to refuse, in its pass (core -C Am. 5 row 60, -K Am. 1 CHAIN-PASS-3).
	if granteeEnt, ok := env.FindIncluded(grantee); !ok || granteeEnt.Type != crypto.TypePeer {
		return fmt.Errorf("%w: leaf cap %s grantee %s does not resolve to a system/peer entity",
			ecerrors.ErrUnresolvableGrantee, capEntity.ContentHash, grantee)
	}

	// 5. Verify capability chain.
	verifyChain := capability.VerifyChain
	if !validity {
		verifyChain = capability.VerifyChainStructure
	}
	if err := verifyChain(capEntity, env.Included, localPeerID); err != nil {
		return err
	}

	return nil
}

// VerifyRequestWithBinding extends VerifyRequest with the cross-cut hook in
// §12.3. After the cap chain validates, the optional checker confirms the
// LEAF cap's grantee is bound to a recognized identity (typically via a
// runtime-peer-attestation cached locally or embedded in the envelope). A nil
// checker means binding-blind operation (V7-only deployments stay backward-
// compatible).
//
// EXTENSION-IDENTITY v3.9 verdict-determinism invariant: the cap-chain
// verdict that participates in cross-peer interaction MUST be determined by
// the cap layer alone (signatures / attenuation / revocation / TTL), uniformly
// across peers; the binding check is a local signal and MUST NOT change a
// cross-peer verdict. This function preserves the invariant by construction:
//
//  1. The chain verdict is VerifyRequest → capability.VerifyChain, which is
//     purely cap-layer (signatures, structure, grantee resolution, linkage,
//     attenuation, delegation caveats — see core/capability/delegation.go).
//     VerifyChain has zero binding/attestation consultation.
//  2. The binding check fires AFTER the chain verdict has already passed,
//     EXACTLY ONCE per request, on the LEAF cap's grantee (capData.Grantee
//     from env.FindIncluded(execData.Capability)). It never walks intermediate
//     chain members — those are owned by VerifyChain. So the X → agent(local-
//     to-X) → Y scenario v3.9 names cannot cause cross-peer divergence here:
//     X's binding state for `agent` is not consulted (agent is intermediate,
//     not leaf).
//
// Self-caps (grantee == local peer) skip the binding check — they are local
// caps the peer issued to itself; the V7 §5.5 root-grant-by-local-peer rule
// already covers them.
func VerifyRequestWithBinding(env entity.Envelope, localPeerID crypto.PeerID, localIdentityHash hash.Hash, checker IdentityBindingChecker) error {
	return verifyRequestWithBinding(env, localPeerID, localIdentityHash, checker, true, nil)
}

func verifyRequestWithBinding(env entity.Envelope, localPeerID crypto.PeerID, localIdentityHash hash.Hash, checker IdentityBindingChecker, validity bool, afterSignature func(types.ExecuteData) error) error {
	if err := verifyRequest(env, localPeerID, validity, afterSignature); err != nil {
		return err
	}
	if checker == nil {
		return nil
	}
	execData, err := types.ExecuteDataFromEntity(env.Root)
	if err != nil {
		return fmt.Errorf("%w: invalid execute: %v", ecerrors.ErrAuthenticationFailed, err)
	}
	capEntity, ok := env.FindIncluded(execData.Capability)
	if !ok {
		return fmt.Errorf("%w: capability not in included", ecerrors.ErrCapabilityDenied)
	}
	capData, err := types.CapabilityTokenDataFromEntity(capEntity)
	if err != nil {
		return fmt.Errorf("%w: invalid capability: %v", ecerrors.ErrCapabilityDenied, err)
	}
	// Self-cap: grantee is the local peer's identity. No binding lookup needed.
	if !localIdentityHash.IsZero() && capData.Grantee == localIdentityHash {
		return nil
	}
	return checker.CheckGranteeBinding(capData.Grantee, env)
}

// errLeafNotAMap: the leaf's data is not a map, so it has no grantee to test;
// the leaf is an invalid capability (403), as before G10.
var errLeafNotAMap = errors.New("capability data is not a map")

// leafGrantee reads a capability's `grantee` from its bytes alone, as an
// address (§1.2), so the leaf's grantee tests answer before the rest of the
// leaf is judged (-41-C G11). Absent and null are the zero Hash. A value that
// is not a well-formed system/hash is an error.
func leafGrantee(capEntity entity.Entity) (hash.Hash, error) {
	var m map[string]cbor.RawMessage
	if err := ecf.Decode(capEntity.Data, &m); err != nil {
		return hash.Hash{}, fmt.Errorf("%w: %v", errLeafNotAMap, err)
	}
	raw, ok := m["grantee"]
	if !ok {
		return hash.Hash{}, nil
	}
	var a hash.Address
	if err := a.UnmarshalCBOR(raw); err != nil {
		return hash.Hash{}, fmt.Errorf("grantee is not a well-formed system/hash: %v", err)
	}
	return hash.Hash(a), nil
}
