package validate

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// catPeerIDForm validates V7 v7.65 §1.5 PeerID encoding + canonical-form
// mandate + §5 wire-acceptance carve-out. Lineage: V7.64 §6.2 PIM-1..PIM-5
// was the original surface (identity-multihash + dual-form decoder); v7.65
// §9.2 directs this category to restructure under the canonical-form mandate.
//
// Restructure scope (v7.65 §9.2, Go-owned):
//   - pim_canonical_form_validates — was pim_target_peer_id_validates (KEEP, reframed)
//   - pim_canonical_form_extracts_pubkey — was pim_identity_form_extracts_pubkey (KEEP, reframed)
//   - pim_sha256_form_is_not_a_peer_id — was pim_legacy_decode_sha256_form_canonicalizes_on_storage, INVERTED at 0.8.3.21 (the §5 decode-and-canonicalize carve-out is withdrawn; the SHA-256 form is not a peer-id)
//   - pim_default_mint_is_canonical_form — was pim_default_is_identity_form (PROMOTED to MUST per v7.65 §9.1)
const catPeerIDForm = "peer_id_form"

// runPeerIDForm exercises V7 v7.65 §1.5 canonical-form mandate against a
// live peer. Canonical wire form for Ed25519 is hash_type=0x00
// (identity-multihash). Non-canonical (SHA-256-form, hash_type=0x01) is
// decoded on the wire per §5 carve-out and canonicalized on storage —
// observable by the canonical content_hash being a pure function of
// (public_key, key_type) regardless of which wire form the peer published.
func runPeerIDForm(ctx context.Context, client *PeerClient) []CheckResult {
	r := NewCheckRunner(catPeerIDForm)

	r.Declare("pim_canonical_form_validates", "V7 §1.5 v7.65 (wire decoder accepts both hash_type=0x00 and 0x01; §5 carve-out)")
	r.Declare("pim_canonical_form_extracts_pubkey", "V7 §1.5 v7.65 (DerivePeerFromPeerID round-trip for canonical identity-multihash form)")
	// `[self]` — GUIDE-CONFORMANCE §5.2. The peer supplies `targetPeerID`, but
	// that input only selects RUN-vs-SKIP; every step that can decide PASS-vs-FAIL
	// runs against this validator's own code (DerivePeerFromPeerID →
	// VerifyPublicKey → ComputePeerIdentityHash → hex → ParseHex, compared to
	// itself). The check's own comment already said so — *"exercises the
	// local-side bridge"* — three declarations above a spec-ref asserting a MUST
	// about the PEER'S STORAGE.
	//
	// So the storage half of v7.65 §5 is **unmeasured against any peer**, and was
	// reading as covered: a sibling that decoded SHA-256-form and stored it
	// uncanonicalized would pass this row unchanged. That is a §5.2b coverage
	// gap (a surface the suite cannot reach), routed rather than papered over —
	// labelling it is the honest floor, not the fix. The reachable half of the
	// rule is covered by `pim_default_mint_is_canonical_form`, which does read
	// what the peer minted.
	r.DeclareSelf("pim_sha256_form_is_not_a_peer_id", "ENTITY-CORE-PROTOCOL §1.5/§3.6 (0.8.3.21: the SHA-256 form of an Ed25519 key is NOT a peer-id — the v7.65 §5 decode-and-canonicalize-on-storage carve-out is withdrawn) — [self]: asserts the IsCanonicalPeerID predicate + content_hash wire-form round-trip locally")
	r.Declare("pim_default_mint_is_canonical_form", "V7 §1.5 v7.65 §4 + §9.1 (canonical-form mandate; SHOULD→MUST promotion: Ed25519 peers MUST publish identity-form wire peer_id)")

	targetPeerID := client.RemotePeerID()

	r.Run("pim_canonical_form_validates", func() CheckOutcome {
		if err := targetPeerID.Validate(); err != nil {
			return FailCheck(fmt.Sprintf("target peer_id %s failed v7.65 Validate: %v", targetPeerID, err))
		}
		return PassCheck("target peer_id is well-formed under v7.65 framing")
	})

	r.Run("pim_canonical_form_extracts_pubkey", func() CheckOutcome {
		dec, err := targetPeerID.Decode()
		if err != nil {
			return FailCheck(fmt.Sprintf("target peer_id %s decode failed: %v", targetPeerID, err))
		}
		switch dec.HashType {
		case crypto.HashTypeIdentity:
			pub, _, ok := crypto.DerivePeerFromPeerID(targetPeerID)
			if !ok {
				return FailCheck(fmt.Sprintf("target peer_id %s is identity-form (canonical) but DerivePeerFromPeerID returned ok=false", targetPeerID))
			}
			if len(pub) != ed25519.PublicKeySize {
				return FailCheck(fmt.Sprintf("extracted public_key has %d bytes, expected %d (ed25519)", len(pub), ed25519.PublicKeySize))
			}
			return PassCheck("canonical identity-form peer_id round-trips to a valid Ed25519 public_key")
		case crypto.HashTypeSHA256:
			_, _, ok := crypto.DerivePeerFromPeerID(targetPeerID)
			if ok {
				return FailCheck("DerivePeerFromPeerID returned ok=true on SHA-256-form PeerID (must return false; pubkey not recoverable from hash digest)")
			}
			return SkipCheck("target uses SHA-256-form; not canonical for Ed25519 under v7.65 §4 (decode succeeds per §5 carve-out but extraction requires out-of-band pubkey)")
		default:
			return FailCheck(fmt.Sprintf("target peer_id %s uses hash_type=0x%02x — v7.65 §1.5 only allocates 0x00 (canonical) and 0x01 (legacy-decode)", targetPeerID, dec.HashType))
		}
	})

	r.Run("pim_sha256_form_is_not_a_peer_id", func() CheckOutcome {
		// 0.8.3.21 withdrew the v7.65 §5 "MAY decode SHA-256-form + canonicalize on
		// storage" carve-out: §1.5 admits ONE form per key_type, so the SHA-256 form
		// of an Ed25519 key is not a peer-id. Assert the predicate (IsCanonicalPeerID
		// false for the SHA-256 form, true for the identity form), then keep the
		// content_hash wire-form round-trip the former vector carried (still valid —
		// content_hash is a pure function of (public_key, key_type), independent of
		// any peer-id spelling).
		pub0, _, ok0 := crypto.DerivePeerFromPeerID(targetPeerID)
		if ok0 {
			shaForm := makeSHA256FormPeerID(pub0)
			if crypto.IsCanonicalPeerID(shaForm) {
				return FailCheck("0.8.3.21: the SHA-256 form of the target's Ed25519 key reported as a peer-id (IsCanonicalPeerID true) — the second spelling is gone")
			}
			if !crypto.IsCanonicalPeerID(targetPeerID) {
				return FailCheck("the target's canonical identity-form peer-id must be a peer-id (IsCanonicalPeerID true)")
			}
		}
		dec, err := targetPeerID.Decode()
		if err != nil {
			return FailCheck(fmt.Sprintf("decode: %v", err))
		}
		if dec.HashType != crypto.HashTypeIdentity {
			return SkipCheck("target uses SHA-256-form; this content_hash round-trip requires an identity-form pubkey to seed the test")
		}
		pub, keyType, ok := crypto.DerivePeerFromPeerID(targetPeerID)
		if !ok {
			return FailCheck("DerivePeerFromPeerID(identity-form) returned ok=false")
		}
		if !targetPeerID.VerifyPublicKey(pub) {
			return FailCheck("VerifyPublicKey(extracted public_key) returned false on identity-form peer_id")
		}
		// V7.67 Phase 2: ComputePeerIdentityHash now takes (pub, keyType);
		// the v7.65 hash_type-arg invariance check is structurally moot
		// under the unified API (no hash_type arg exists).
		canonicalFromIdentity, err := types.ComputePeerIdentityHash(pub, keyType)
		if err != nil {
			return FailCheck(fmt.Sprintf("ComputePeerIdentityHash: %v", err))
		}
		// The hex is the full wire form and its length is implied by its own
		// leading format byte — never a constant (SPECIFICATION-FORMAT §8.4.5;
		// EXTENSION-NETWORK §6.5.3.1 as ruled 2026-08-10). This asserted 66,
		// which is the SHA-256 value, so it FAILED on a conformant SHA-384-home
		// peer with "canonical hex length is 98". ParseHex is the ruled
		// strictness test itself — it rejects any hex whose length disagrees
		// with its own format byte — so round-tripping through it is a
		// STRONGER assertion than the constant was, not a weaker one: it also
		// rejects a 98-char string claiming `00`.
		canonicalHex := hex.EncodeToString(canonicalFromIdentity.Bytes())
		reparsed, err := hash.ParseHex(canonicalHex)
		if err != nil {
			return FailCheck(fmt.Sprintf("canonical hex %q is not a well-formed content_hash wire form: %v", canonicalHex, err))
		}
		if reparsed != canonicalFromIdentity {
			return FailCheck("canonical hex does not round-trip back to the same content_hash")
		}
		return PassCheck(fmt.Sprintf("0.8.3.21: SHA-256 form is not a peer-id; canonical content_hash invariant under wire-form (hash=%s, %d hex chars under format 0x%02x)",
			canonicalHex[:10]+"…", len(canonicalHex), canonicalFromIdentity.Algorithm))
	})

	r.Run("pim_default_mint_is_canonical_form", func() CheckOutcome {
		// v7.65 §4 + §9.1: SHOULD→MUST promotion. Ed25519 peers MUST publish
		// canonical-form wire peer_id (identity-multihash, hash_type=0x00).
		// SHA-256-form publishing is non-conformant under v7.65 §4 mandate.
		dec, err := targetPeerID.Decode()
		if err != nil {
			return FailCheck(fmt.Sprintf("decode: %v", err))
		}
		switch dec.HashType {
		case crypto.HashTypeIdentity:
			return PassCheck("target's wire peer_id is canonical form (hash_type=0x00 identity-multihash) per v7.65 §4 mandate")
		case crypto.HashTypeSHA256:
			return FailCheck("target's wire peer_id uses SHA-256-form (hash_type=0x01) — non-canonical for Ed25519 under v7.65 §4 + §9.1 MUST promotion. Decode is permitted at the §5 carve-out boundary but mint MUST use canonical form")
		default:
			return FailCheck(fmt.Sprintf("unsupported hash_type 0x%02x", dec.HashType))
		}
	})

	return r.Results()
}
