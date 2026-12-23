package capability

import (
	"bytes"
	"errors"
	"fmt"
	"sort"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

const maxChainDepth = 64

// granterPeerIDFromIncluded returns the namespace owner peer_id for a
// cap's resource canonicalization in chain validation (the chain-validation
// analogue of ResolveGranterPeerID).
//
// Per §PR-8 each cap's resource patterns canonicalize against ITS OWN
// granter's namespace, not the chain root's. A re-attenuated leaf's
// granter is the peer that did the delegation, distinct from the root
// granter (typically the local peer). The earlier implementation returned
// localPeerID unconditionally — that admitted attenuation cases where a
// foreign-granter leaf's bare-wildcard pattern was treated as covering
// the local peer's namespace, which is wrong per PR-8 chain semantics
// (the v7.73 V2(a) substrate-FAIL across Go / Rust / Py).
//
// Resolution algorithm mirrors verifyRootGranter / peerIDFromPeerEntity:
// single-sig → look up granter entity in `included` → derive peer_id from
// (key_type, public_key) per v7.65 §1.5. Multi-sig falls back to
// localPeerID (M3 root-only invariant).
func granterPeerIDFromIncluded(granter types.Granter, included map[hash.Hash]entity.Entity, localPeerID crypto.PeerID) (crypto.PeerID, error) {
	if granter.IsMulti() {
		return localPeerID, nil
	}
	granterHash, _ := granter.SingleHash()
	if granterHash.IsZero() {
		// See ResolveGranterPeerID for the zero-granter rationale.
		return localPeerID, nil
	}
	granterEnt, ok := included[granterHash]
	if !ok {
		return "", fmt.Errorf("granter identity %s not in envelope.included", granterHash)
	}
	return peerIDFromPeerEntity(granterEnt)
}

// ResolveGranterPeerIDFromIncluded resolves the granter's peer_id from an
// envelope `included` map rather than the content store — the exported form of
// granterPeerIDFromIncluded, for the outbound-sub-dispatch presented-authority
// check (§5.2 PD-2), where the target peer's identity travels in-band with the
// presented capability and is not necessarily in the local store.
func ResolveGranterPeerIDFromIncluded(granter types.Granter, included map[hash.Hash]entity.Entity, localPeerID crypto.PeerID) (crypto.PeerID, error) {
	return granterPeerIDFromIncluded(granter, included, localPeerID)
}

// VerifyChain validates a capability token's delegation chain end-to-end:
// signatures, temporal validity, grantee→granter linkage, attenuation,
// delegation caveats, and that the root cap's granter is the local peer.
//
// Per PROPOSAL-UNIFIED-CHAIN-WALK-PRIMITIVE §3.1, this delegates the chain
// walk to CollectAuthorityChain and validates each level over the returned
// chain. ChainUnreachable / ChainTooDeep errors take precedence over
// per-level validation errors when both apply (the walker errors before
// validation runs). Both fail closed; the difference is which error code
// fires for compound-failure cases.
func VerifyChain(capEntity entity.Entity, included map[hash.Hash]entity.Entity, localPeerID crypto.PeerID) error {
	return verifyChain(capEntity, included, localPeerID, chainFull)
}

// VerifyChainStructure is VerifyChain without the per-link validity step:
// S-5's chain step (core rev 7 G-1 — chain → scope → validity → revocation,
// each its own step). A caller that uses it MUST apply ChainValidity after
// its scope check, so an expired capability presented outside its scope is
// capability_denied at every seat.
func VerifyChainStructure(capEntity entity.Entity, included map[hash.Hash]entity.Entity, localPeerID crypto.PeerID) error {
	return verifyChain(capEntity, included, localPeerID, chainStructure)
}

// VerifyChainAsSender is the chain check a sender runs on a credential the
// target minted (core §1.4; post-0.8.3.37 -A): only the checks whose answer
// the credential's bytes fix. It reads no clock — no validity step, and
// max_delegation_ttl measured from the link's own created_at, unclamped (A1,
// A2). The clock halves are the target's, on arrival, against its own clock:
// a sender whose clock runs behind would otherwise refuse a link the target
// accepts.
func VerifyChainAsSender(capEntity entity.Entity, included map[hash.Hash]entity.Entity, minter crypto.PeerID) error {
	return verifyChain(capEntity, included, minter, chainBytes)
}

// chainMode says which of the chain's checks verifyChain runs.
type chainMode int

const (
	// chainFull runs every check, validity included, on this peer's clock.
	chainFull chainMode = iota
	// chainStructure leaves the validity step to its caller (S-5, core rev
	// 7 G-1). It is still this peer's verdict, so the TTL clamp stays.
	chainStructure
	// chainBytes reads no clock at all: a sender's check (-A).
	chainBytes
)

// ChainValidity is S-5's validity step (core rev 7 G-1): S-8's predicate on
// every link of capEntity's chain, leaf first. Not yet valid — including a
// link future-dated past F + S (G-2) — is ErrCapabilityNotYetValid; past its
// end, or an empty interval (G-6), is ErrCapabilityExpired. A chain that does
// not resolve is the chain step's verdict, not this one's: run it first.
func ChainValidity(capEntity entity.Entity, included map[hash.Hash]entity.Entity) error {
	chain, err := CollectAuthorityChain(capEntity, IncludedResolver(included))
	if err != nil {
		return fmt.Errorf("%w: %v", ecerrors.ErrCapabilityDenied, err)
	}
	for _, link := range chain {
		data, err := types.CapabilityTokenDataFromEntity(link)
		if err != nil {
			return fmt.Errorf("%w: invalid capability data: %v", ecerrors.ErrCapabilityDenied, err)
		}
		if err := linkValidity(link.ContentHash, data); err != nil {
			return err
		}
	}
	return nil
}

// linkValidity is S-8's one predicate on one link, on F with skew S. A link
// future-dated past F + S is not yet valid whatever its not_before says (a
// delegator must not choose the clock its own bound is measured on); core
// rev 7 G-2 gives it capability_not_yet_valid — the predicate's own
// inequality on created_at, which heals as F advances.
func linkValidity(h hash.Hash, capData types.CapabilityTokenData) error {
	f, s := FreshnessNow(), Skew()
	switch CapabilityValidity(capData, f, s) {
	case NotYetValid:
		return fmt.Errorf("%w: %w: cap %s (created_at > F + S, or start − S > F)", ecerrors.ErrCapabilityDenied, ecerrors.ErrCapabilityNotYetValid, h)
	case PastEnd:
		return fmt.Errorf("%w: %w: cap %s (an empty interval, or F ≥ end + S)", ecerrors.ErrCapabilityDenied, ecerrors.ErrCapabilityExpired, h)
	}
	return nil
}

func verifyChain(capEntity entity.Entity, included map[hash.Hash]entity.Entity, localPeerID crypto.PeerID, mode chainMode) error {
	// Bind every included map key to the entity it addresses before any
	// resolution. Chain-granter, per-link signer identity, and grantee
	// resolution all read entities BY HASH out of `included`; a mis-keyed entry
	// substitutes an attacker's key under a victim's identity hash (core-rust
	// routed 2026-09-13). VerifyChain enforces it here — not only in
	// VerifyRequest — because the §7a.2a presented-authority arm calls VerifyChain
	// directly with a bundle merged from the parent envelope's included, and that
	// arm deliberately relaxes root-trust, so the link-signature substitution
	// bites hardest exactly there.
	if err := entity.VerifyIncludedKeyBinding(included); err != nil {
		return fmt.Errorf("%w: %v", ecerrors.ErrCapabilityDenied, err)
	}
	chain, err := CollectAuthorityChain(capEntity, IncludedResolver(included))
	if err != nil {
		// V7 §4.10(b) (v7.75 §9.1 floor MUST): a chain that exceeds the impl's
		// max depth is a client-correctable structural excess, not an
		// authz verdict — preserve ErrChainTooDeep so execute.go can map
		// it to (400, chain_depth_exceeded) instead of collapsing it into
		// the (403, capability_denied) default. Keystone analysis caught
		// the 403/400 conflation: 403 would conflate "too deep" with
		// "you lack the capability", which a caller cannot distinguish.
		if errors.Is(err, ecerrors.ErrChainTooDeep) || errors.Is(err, ecerrors.ErrUnsupportedContentHashFormat) {
			return err
		}
		return fmt.Errorf("%w: %v", ecerrors.ErrCapabilityDenied, err)
	}

	// Core -H DRAFT 1 H1: every entity the chain collects is a
	// system/capability/token, refused otherwise with M3's structural checks
	// and before any signature (and so before the format test below, which
	// follows M3's loop). §7.3 separates the statements one key signs by
	// type, which is inside the hashed bytes; read without its type, any
	// entity a granter signed for another purpose whose fields read as a
	// token's would verify as a delegation. At every caller of this function:
	// a request's chain, the presented-authority arm, stored authority.
	for _, link := range chain {
		if err := linkIsCapabilityToken(link); err != nil {
			return err
		}
	}

	// -41-C G11 (DRAFT 3): the minted_under test reads the collection, once,
	// after it and before every other link test (core post-0.8.3.25 B C-10:
	// a presented capability that carries minted_under is refused, every
	// link). It ran inside the per-link loop, so a leaf's own structural
	// defect answered first.
	for _, link := range chain {
		capData, err := types.CapabilityTokenDataFromEntity(link)
		if err != nil {
			return fmt.Errorf("%w: invalid capability data: %v", ecerrors.ErrCapabilityDenied, err)
		}
		if capData.MintedUnder != nil {
			return fmt.Errorf("%w: capability %s carries minted_under: a grant minted at a caller's request is never presented (B C-10)", ecerrors.ErrCapabilityDenied, link.ContentHash)
		}
	}

	// -41-B G4 (DRAFT 6): every address inside the chain under a format this
	// peer does not run is refused by name, never compared or resolved. The
	// per-link loop runs leaf first, and a link's step reads its PARENT's
	// grantee (linkage) and granter (attenuation frame), so an interior
	// address was compared or resolved at its child's step and answered 403
	// before its own link's format test ran. Test them all here, before any
	// link test reads one. A multi-granter's every listed signer is tested
	// too, threshold met or not (DRAFT 7, arch -30-n A-30i-2): M4's count
	// stops at the threshold, so a test made where a signer is looked up
	// would answer one root two ways by list order.
	for _, link := range chain {
		capData, err := types.CapabilityTokenDataFromEntity(link)
		if err != nil {
			return fmt.Errorf("%w: invalid capability data: %v", ecerrors.ErrCapabilityDenied, err)
		}
		if g, single := capData.Granter.SingleHash(); single && !g.IsZero() && !g.Runs() {
			return fmt.Errorf("%w: capability %s granter is under format 0x%02x (-41-B G4)", ecerrors.ErrUnsupportedContentHashFormat, link.ContentHash, g.Algorithm)
		}
		if multi, ok := capData.Granter.Multi(); ok {
			for _, sg := range multi.Signers {
				if !sg.IsZero() && !sg.Runs() {
					return fmt.Errorf("%w: capability %s lists a signer under format 0x%02x (-41-B G4)", ecerrors.ErrUnsupportedContentHashFormat, link.ContentHash, sg.Algorithm)
				}
			}
		}
		if !capData.Grantee.IsZero() && !capData.Grantee.Runs() {
			return fmt.Errorf("%w: capability %s grantee is under format 0x%02x (-41-B G4)", ecerrors.ErrUnsupportedContentHashFormat, link.ContentHash, capData.Grantee.Algorithm)
		}
	}

	// Per-level validation: signature, temporal, and (for non-root levels)
	// grantee→granter linkage + attenuation + delegation caveats.
	for i, current := range chain {
		capData, err := types.CapabilityTokenDataFromEntity(current)
		if err != nil {
			return fmt.Errorf("%w: invalid capability data: %v", ecerrors.ErrCapabilityDenied, err)
		}

		// M3 content validation MUST run at chain-walk entry per
		// PROPOSAL-MULTISIG-CORE-PRIMITIVE §3.3. Use double-%w so
		// callers can match either ErrCapabilityDenied (general
		// chain-rejection class) OR the specific structural-error
		// class returned by ValidateStructure (e.g.,
		// ErrUnresolvableGrantee for SEC-18 zero-grantee rejection).
		if err := capData.ValidateStructure(); err != nil {
			return fmt.Errorf("%w: %w", ecerrors.ErrCapabilityDenied, err)
		}

		// Core rev 3 S-13: a delegation caveat the verifier does not
		// implement denies — MUST-ignore is the rule for extensibility and
		// the wrong one for restriction, where skipping is widening.
		if k := UnknownDelegationCaveat(current); k != "" {
			return fmt.Errorf("%w: delegation_caveats field %q is not understood (a restriction not understood denies)", ecerrors.ErrCapabilityDenied, k)
		}

		// H1 (§5.2/§5.4, 0.8.2.21): a capability any of whose resource scope
		// patterns is unmatchable (canonicalizes to NEVER_MATCH — a "*/"/"./"/
		// "../"-leading pattern) is INVALID at verification. Unmatchable in an
		// include grants nothing; in an exclude it carves out nothing, so the
		// grant is silently wider than written (fail-open). Refused at mint/
		// delegate too (§6.2, 400 invalid_path); here it is treated as an
		// invalid capability. The two readings diverge across a peer boundary,
		// so this is a MUST.
		if bad := FirstUnmatchableScopePattern(capData.Grants); bad != "" {
			return fmt.Errorf("%w: capability carries an unmatchable scope pattern %q (§5.4 NEVER_MATCH; 0.8.2.21 H1)",
				ecerrors.ErrCapabilityDenied, bad)
		}

		// Per-link temporal validity (F3 / V7 §5.5) — every link, not just
		// the leaf. Skipped by VerifyChainStructure, whose caller applies it
		// as its own step after scope (core rev 7 G-1).
		if mode == chainFull {
			if err := linkValidity(current.ContentHash, capData); err != nil {
				return err
			}
		}

		// Site 1: per-link signature verification (V7 §5.5; M4).
		if err := verifyLinkSignatures(current, capData, included); err != nil {
			return err
		}

		// V7 v7.39 §3.6 + §5.5 (PROPOSAL-ROLE-V2.0 PR-3): grantee
		// resolution. The cap's `grantee` MUST resolve to a present
		// `system/peer` entity in either the local content store
		// or the wire envelope's `included` map. Per-link, not just at
		// the leaf — every cap in the chain has its own grantee, and
		// each MUST resolve. Closes the bearer-cap surface area:
		// without this check, a cap with `grantee = zero-hash` (or any
		// other unresolvable hash) would be honored as if any holder
		// could wield it. Self-caps (grantee == granter) pass naturally
		// because the granter's identity was already required for
		// signature verification above.
		if !capData.Grantee.IsZero() && !capData.Grantee.Runs() {
			return fmt.Errorf("%w: cap %s grantee is under format 0x%02x (-41-B G4)", ecerrors.ErrUnsupportedContentHashFormat, current.ContentHash, capData.Grantee.Algorithm)
		}
		if granteeEnt, ok := included[capData.Grantee]; !ok || granteeEnt.Type != crypto.TypePeer {
			return fmt.Errorf("%w: cap %s grantee %s does not resolve to a system/peer entity",
				ecerrors.ErrUnresolvableGrantee, current.ContentHash, capData.Grantee)
		}

		// Site 3: root granter identity check (V7 §5.5; M6).
		if i == len(chain)-1 {
			if err := verifyRootGranter(current, capData, included, localPeerID); err != nil {
				return err
			}
			continue
		}

		// Non-root: verify linkage and attenuation against the parent.
		// By M3, multi-sig caps cannot reach this branch — they're roots.
		parentEntity := chain[i+1]
		parentData, err := types.CapabilityTokenDataFromEntity(parentEntity)
		if err != nil {
			return fmt.Errorf("%w: invalid parent capability: %v", ecerrors.ErrCapabilityDenied, err)
		}
		// Site 2: chain linkage (V7 §5.5; M5 — code unchanged in form).
		// Defensive: if M3 was bypassed somehow, single-sig extraction below
		// fails closed.
		currentGranterHash, single := capData.Granter.SingleHash()
		if !single {
			return fmt.Errorf("%w: non-root capability has multi-sig granter (M3 violated)", ecerrors.ErrCapabilityDenied)
		}
		if parentData.Grantee != currentGranterHash {
			return fmt.Errorf("%w: parent grantee != current granter", ecerrors.ErrCapabilityDenied)
		}
		// Per §PR-8: each cap's resource patterns canonicalize against ITS
		// OWN granter's namespace. For attenuation (child ⊆ parent), resolve
		// each cap's granter peer_id and use them when comparing patterns.
		childGranterPeerID, err := granterPeerIDFromIncluded(capData.Granter, included, localPeerID)
		if err != nil {
			return fmt.Errorf("%w: child granter unresolvable: %v", ecerrors.ErrCapabilityDenied, err)
		}
		parentGranterPeerID, err := granterPeerIDFromIncluded(parentData.Granter, included, localPeerID)
		if err != nil {
			return fmt.Errorf("%w: parent granter unresolvable: %v", ecerrors.ErrCapabilityDenied, err)
		}
		if !IsAttenuated(capData, parentData, childGranterPeerID, parentGranterPeerID, localPeerID) {
			return fmt.Errorf("%w: capability not properly attenuated", ecerrors.ErrCapabilityDenied)
		}
		if err := checkDelegationCaveats(parentData, capData, i, mode != chainBytes); err != nil {
			return err
		}
	}
	return nil
}

// DecodeCapability is "decodable as a capability" as core -H H2 reads it at
// §5.2 check_grant_covers and §6.3 check_path_permission: the entity's type is
// system/capability/token, and its data decodes as one. A capability that
// reached a check without verify_capability_chain (an in-process caller
// capability, a compute/apply override) is type-tested here, not only at H1.
// An error is a refusal: the caller answers as for an undecodable capability.
func DecodeCapability(e entity.Entity) (types.CapabilityTokenData, error) {
	if e.Type != types.TypeCapToken {
		return types.CapabilityTokenData{}, fmt.Errorf("%w: %s is a %s, not a %s (-H H2: decodable as a capability includes its type)", ecerrors.ErrCapabilityDenied, e.ContentHash, e.Type, types.TypeCapToken)
	}
	return types.CapabilityTokenDataFromEntity(e)
}

// linkIsCapabilityToken is core -H H1's test on one collected entity: its
// type is system/capability/token, or it is no link (403 capability_denied).
func linkIsCapabilityToken(link entity.Entity) error {
	if link.Type != types.TypeCapToken {
		return fmt.Errorf("%w: chain link %s is a %s, not a %s (-H H1: a signature means what its type says)", ecerrors.ErrCapabilityDenied, link.ContentHash, link.Type, types.TypeCapToken)
	}
	return nil
}

// verifyLinkSignatures runs Site 1: per-link signature verification (M4).
// For single-sig granters it finds the one signature and verifies it. For
// multi-sig granters it runs the K-of-N inner loop with deduplication and
// short-circuits at threshold.
func verifyLinkSignatures(current entity.Entity, capData types.CapabilityTokenData, included map[hash.Hash]entity.Entity) error {
	if granterHash, single := capData.Granter.SingleHash(); single {
		// -41-B G4: the granter is the address this step resolves.
		if !granterHash.IsZero() && !granterHash.Runs() {
			return fmt.Errorf("%w: capability %s granter is under format 0x%02x", ecerrors.ErrUnsupportedContentHashFormat, current.ContentHash, granterHash.Algorithm)
		}
		// Any signature by the granter over this link that verifies suffices;
		// signatures by other signers, and ones by the granter that do not
		// verify, are ignored (§5.5 signature_verifies, 0.8.3.29 F159). Taking
		// the first signature over the link let anyone who can add to included
		// deny an honest chain by adding one that sorted first.
		overLink := signaturesOver(current.ContentHash, included)
		if len(overLink) == 0 {
			return fmt.Errorf("%w: no signature over capability %s is in the presented chain (included carries none for this link; a sender bundles only a signature bound at the §3.5 invariant pointer)", ecerrors.ErrCapabilityDenied, current.ContentHash)
		}
		if len(signaturesBy(overLink, granterHash)) == 0 {
			return fmt.Errorf("%w: no signature over capability %s is by its granter %s", ecerrors.ErrCapabilityDenied, current.ContentHash, granterHash)
		}
		granterEntity, ok := included[granterHash]
		if !ok {
			return fmt.Errorf("%w: granter identity not found", ecerrors.ErrCapabilityDenied)
		}
		granterData, err := types.PeerDataFromEntity(granterEntity)
		if err != nil {
			return fmt.Errorf("%w: invalid granter identity: %v", ecerrors.ErrCapabilityDenied, err)
		}
		// §7.3: a key_type whose verification this peer does not state is
		// 400 unsupported_key_type where a signature under it must verify; a
		// signature that does not verify is the walker's unannotated DENY,
		// 403 capability_denied (post-0.8.4 -C rows 4 and 21). Both read 401
		// authentication_failed until 2026-12-06.
		if kt, ktOK := granterData.KeyTypeByte(); !ktOK || !crypto.Verifies(kt) {
			return fmt.Errorf("%w: granter key_type %q is not one this peer verifies", ecerrors.ErrUnsupportedKeyType, granterData.KeyType)
		}
		if !signatureVerifies(current.ContentHash, granterHash, granterData, included) {
			return fmt.Errorf("%w: no signature over capability %s by its granter verifies", ecerrors.ErrCapabilityDenied, current.ContentHash)
		}
		return nil
	}

	// Multi-sig path (M4).
	multi, _ := capData.Granter.Multi()
	// Defensive bound checks (already enforced by M3 at chain-walk entry).
	if len(multi.Signers) < 2 || multi.Threshold < 2 || multi.Threshold > uint64(len(multi.Signers)) {
		return fmt.Errorf("%w: malformed multi-granter", ecerrors.ErrCapabilityDenied)
	}
	seen := make(map[hash.Hash]struct{}, len(multi.Signers))
	var valid uint64
	for _, candidate := range multi.Signers {
		if _, dup := seen[candidate]; dup {
			continue
		}
		seen[candidate] = struct{}{}
		// -41-B G4: each signer is an address this step resolves.
		if !candidate.IsZero() && !candidate.Runs() {
			return fmt.Errorf("%w: capability %s names a signer under format 0x%02x", ecerrors.ErrUnsupportedContentHashFormat, current.ContentHash, candidate.Algorithm)
		}
		candidateIdentity, ok := included[candidate]
		if !ok {
			continue
		}
		idData, err := types.PeerDataFromEntity(candidateIdentity)
		if err != nil {
			continue
		}
		// Any verifying signature by this constituent counts it (0.8.3.29
		// F159): a planted non-verifying one naming it must not remove it.
		if !signatureVerifies(current.ContentHash, candidate, idData, included) {
			continue
		}
		valid++
		if valid >= multi.Threshold {
			return nil
		}
	}
	return fmt.Errorf("%w: multi-sig threshold not met (got %d, need %d)", ecerrors.ErrCapabilityDenied, valid, multi.Threshold)
}

// verifyRootGranter runs Site 3: root granter identity check (M6).
// Single-sig: root granter peer_id must equal local peer. Multi-sig: local
// peer must be in signers AND must have signed.
func verifyRootGranter(root entity.Entity, capData types.CapabilityTokenData, included map[hash.Hash]entity.Entity, localPeerID crypto.PeerID) error {
	if granterHash, single := capData.Granter.SingleHash(); single {
		granterEntity, ok := included[granterHash]
		if !ok {
			return fmt.Errorf("%w: root granter identity not found", ecerrors.ErrCapabilityDenied)
		}
		granterData, err := types.PeerDataFromEntity(granterEntity)
		if err != nil {
			return fmt.Errorf("%w: invalid root granter identity: %v", ecerrors.ErrCapabilityDenied, err)
		}
		// v7.65 §1.5: derive peer_id from public_key (canonical form).
		// Previously read granterData.PeerID; v7.65 drops peer_id from data.
		ktByte, ktOK := granterData.KeyTypeByte()
		if !ktOK {
			return fmt.Errorf("%w: granter key_type %q not supported", ecerrors.ErrCapabilityDenied, granterData.KeyType)
		}
		granterPID, err := crypto.PeerIDFromPublicKey(granterData.PublicKey, ktByte)
		if err != nil {
			return fmt.Errorf("%w: derive granter peer_id: %v", ecerrors.ErrCapabilityDenied, err)
		}
		if string(granterPID) != string(localPeerID) {
			return fmt.Errorf("%w: root capability granter is not local peer", ecerrors.ErrCapabilityDenied)
		}
		return nil
	}

	// Multi-sig root (landed §5.5 M6): valid only where the local peer is in
	// signers and has signed. Site 3 runs before Site 1 in V7 §5.5 ordering;
	// this branch does its own signature verification rather than depending
	// on Site 1's loop.
	multi, _ := capData.Granter.Multi()
	for _, candidate := range multi.Signers {
		candidateIdentity, ok := included[candidate]
		if !ok {
			continue
		}
		idData, err := types.PeerDataFromEntity(candidateIdentity)
		if err != nil {
			continue
		}
		// v7.65 §1.5: derive peer_id from public_key.
		ktByte, ktOK := idData.KeyTypeByte()
		if !ktOK {
			continue
		}
		candPID, err := crypto.PeerIDFromPublicKey(idData.PublicKey, ktByte)
		if err != nil {
			continue
		}
		if string(candPID) != string(localPeerID) {
			continue
		}
		// This candidate is the local peer. Confirm they actually signed:
		// any verifying signature by it suffices (0.8.3.29 F159).
		if signatureVerifies(root.ContentHash, candidate, idData, included) {
			return nil
		}
	}
	return fmt.Errorf("%w: multi-sig root requires local peer in signers AND signed", ecerrors.ErrCapabilityDenied)
}

// IsAttenuated checks that child's grants are a subset of parent's grants.
// Each cap's resource patterns canonicalize against ITS OWN granter's
// namespace per §PR-8 (V7 §5.5); pass the resolved granter peer_id for
// each cap. localPeerID is the §5.5a scope_subset local reference — the value
// an absent `peers` scope defaults to ({include:[local_peer_id]}, §3.6); it is
// unused by the id-scope arms (operations/peers match literally) and by the
// path-scope handler/resource canonicalization here (which use the granter
// peer_ids), and is consulted only to construct that peers default.
func IsAttenuated(child, parent types.CapabilityTokenData, childGranterPeerID, parentGranterPeerID, localPeerID crypto.PeerID) bool {
	// Every child grant must be covered by some parent grant.
	for _, childGrant := range child.Grants {
		covered := false
		for _, parentGrant := range parent.Grants {
			if grantCovers(parentGrant, childGrant, parentGranterPeerID, childGranterPeerID, localPeerID) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}

	// S-8 (rev 14): landed §5.6's nil-vs-finite rule stands. A link whose
	// expires_at is later than its parent's is refused (two fields, compared
	// exactly), and so is a link with no expires_at under a parent that has
	// one. Revision 13 accepted the second; revision 14 withdrew that (F97).
	if parent.ExpiresAt != nil {
		if child.ExpiresAt == nil || *child.ExpiresAt > *parent.ExpiresAt {
			return false
		}
	}

	return true
}

// grantCovers checks if a parent grant covers a child grant (§5.5a
// grant_subset). Path-scope dimensions (handlers, resources) match via the
// §5.4 MatchesPattern, canonicalizing against each cap's own granter peer_id
// per §PR-8. Id-scope dimensions (operations, peers) match via the §5.2
// id-scope grammar (idScopeSubset) — literal, NOT MatchesPattern; applying the
// §5.4 path matcher to an id dimension is the F40 defect and, on a *subset*
// check, is over-permissive (a child op a literal match would reject is judged
// covered), diverging from CheckPermission's own id-scope matcher. localPeerID
// supplies the {include:[local_peer_id]} default for an absent peers scope.
func grantCovers(parent, child types.GrantEntry, parentGranterPeerID, childGranterPeerID, localPeerID crypto.PeerID) bool {
	// §5.6 grant_subset opens with §5.2 grant_readable (0.8.3.24), PER GRANT
	// PAIR: an unreadable child grant is covered by nothing, and an unreadable
	// parent grant covers nothing — but IsAttenuated still tries the child
	// against every other parent grant, so a readable sibling may cover it
	// (keystone G-5). That is the dispatch rule applied to attenuation.
	if !GrantReadable(child) || !GrantReadable(parent) {
		return false
	}
	// All child handlers must be covered by some parent handler pattern
	// (path-scope, §5.4). §5.6 pattern_covers canonicalizes both operands
	// against local_peer_id; go compared them raw until 2026-10-05
	// (PROPOSAL-POST-0.8.3.24 §3, the `handlers` row).
	canonLocal := func(s string) string { return Canonicalize(s, localPeerID) }
	for _, childHandler := range child.Handlers.Include {
		matched := false
		for _, parentHandler := range parent.Handlers.Include {
			if pathPatternCovers(canonLocal(parentHandler), canonLocal(childHandler)) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}

	// Operations subset (id-scope, §5.2 grammar — include coverage AND
	// parent-exclude inheritance). NOT the §5.4 path matcher: `operations` is
	// id-scope, and a superset path matcher on a subset check over-grants.
	// `{include:["*"]}` still covers any operation and `{include:["compute/*"]}`
	// any compute/… operation (the SI-24 wildcard-parent case), because the
	// id-scope grammar carries bare "*" and trailing "/*" — only the path
	// transforms are dropped.
	if !idScopeSubset(child.Operations, parent.Operations) {
		return false
	}

	// All child resources must match some parent resource (path-scope, §5.4).
	// Each side canonicalizes against its own granter's namespace per §PR-8.
	for _, childRes := range child.Resources.Include {
		canonChild := Canonicalize(childRes, childGranterPeerID)
		matched := false
		for _, parentRes := range parent.Resources.Include {
			canonParent := Canonicalize(parentRes, parentGranterPeerID)
			if pathPatternCovers(canonParent, canonChild) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}

	// Peers subset (id-scope, §5.2 grammar). Absent on either side defaults to
	// {include:[local_peer_id]} (§3.6). This dimension was NOT checked here
	// before: a child grant could carry a BROADER `peers` scope than its parent
	// and be judged a valid subset — latent while no grant carried a peers
	// scope, but reachable the moment PD-2's presented/peers-scoped caps go
	// live (§5.2 outbound sub-dispatch). A child that widens `peers` down a
	// delegation chain is exactly the escalation nobody re-checks.
	childPeers := types.CapabilityScope{Include: []string{string(localPeerID)}}
	if child.Peers != nil {
		childPeers = *child.Peers
	}
	parentPeers := types.CapabilityScope{Include: []string{string(localPeerID)}}
	if parent.Peers != nil {
		parentPeers = *parent.Peers
	}
	if !idScopeSubset(childPeers, parentPeers) {
		return false
	}

	// Parent-exclude inheritance for the PATH-scope dimensions (F4 / §5.6
	// scope_subset). A child grant MUST inherit every exclude the parent
	// carries: without this, a delegating peer could split a grant to DROP an
	// exclude the parent imposed, re-granting a region the parent explicitly
	// denied (the attenuation bypass §5.6 names; Rust/Python enforce it). The
	// id-scope dimensions (operations, peers) fold their exclude-inheritance
	// into idScopeSubset above; only handlers/resources remain here. Resources
	// canonicalize against each cap's own granter namespace (PR-8); handlers
	// against local_peer_id (§5.6 pattern_covers).
	canonChild := func(s string) string { return Canonicalize(s, childGranterPeerID) }
	canonParent := func(s string) string { return Canonicalize(s, parentGranterPeerID) }
	if !excludesInherited(parent.Handlers.Exclude, child.Handlers.Exclude, canonLocal, canonLocal) {
		return false
	}
	if !excludesInherited(parent.Resources.Exclude, child.Resources.Exclude, canonParent, canonChild) {
		return false
	}

	// Constraint attenuation (G3): child must retain all parent constraint
	// keys with byte-identical values. Child MAY add new constraint keys
	// (safe — adds restriction).
	if !checkMapAttenuation(parent.Constraints, child.Constraints, true) {
		return false
	}

	// Allowance attenuation (G3): child must not add keys the parent doesn't
	// have. Existing keys must be byte-identical. Child MAY remove allowance
	// keys (safe — removes privilege).
	if !checkMapAttenuation(parent.Allowances, child.Allowances, false) {
		return false
	}

	return true
}

// idScopeSubset implements §5.5a scope_subset for an id-scope dimension
// (operations, peers): every child include pattern is covered by some parent
// include pattern, AND every parent exclude is inherited by some child exclude.
// Coverage uses the §5.2 id-scope grammar via idScopeMatches
// (pattern_covers(outer, inner) form: idScopeMatches(outerPattern, innerValue)) —
// literal identifiers with bare "*" and trailing "/*", never the §5.4 path
// transforms. Canonicalizing an id dimension here widens authority down a
// delegation chain (§5.5a) — the exact place nobody re-checks — which is why
// this dispatches on scope type exactly as matches_scope does.
func idScopeSubset(child, parent types.CapabilityScope) bool {
	// Every child include pattern covered by some parent include pattern.
	for _, childPattern := range child.Include {
		covered := false
		for _, parentPattern := range parent.Include {
			if idScopeMatches(parentPattern, childPattern) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	// Child must inherit all parent excludes: each parent exclude covered by
	// some child exclude (a broader child exclude covers a narrower parent one;
	// a narrower child exclude does not cover a broader parent, which would
	// re-open a denied region).
	for _, parentEx := range parent.Exclude {
		childHas := false
		for _, childEx := range child.Exclude {
			if idScopeMatches(childEx, parentEx) {
				childHas = true
				break
			}
		}
		if !childHas {
			return false
		}
	}
	return true
}

// pathPatternCovers is §5.6 pattern_covers for a path-scope dimension: does
// outer authorize at least everything inner does? Both operands arrive in the
// form the caller compares (canonical for resources, raw for handlers).
//
// The unmatchable arm is FIRST and covers BOTH operands (§5.4: matches_pattern
// is false when either side is NEVER_MATCH). go has no NEVER_MATCH sentinel —
// Canonicalize passes "*/", "./", "../"-leading patterns through unchanged —
// so without this arm MatchesPattern's exact-match branch judged an
// unmatchable pattern to cover ITSELF, and a bare "*" handler parent to cover
// it. On an include that let a child carry a pattern the parent never granted;
// on an exclude it let a child "inherit" an exclude that carves out nothing.
// The H1 gate refuses such a capability at mint and at chain verification, but
// IsAttenuated is also called on grants nobody has gated (ext/role's define
// and delegate checks), so the rule must hold here on its own input.
// (CP-16 tranche D, the L4-*-NEVER_MATCH cells.)
func pathPatternCovers(outer, inner string) bool {
	if IsUnmatchablePattern(outer) || IsUnmatchablePattern(inner) {
		return false
	}
	return MatchesPattern(inner, outer)
}

// excludesInherited reports whether the child's exclude patterns cover every
// one of the parent's exclude patterns (F4 / V7 §5.6). For each parent exclude
// Pe, some child exclude Ce must deny at least everything Pe does — i.e. Pe (as
// a representative path) MUST match Ce (as a pattern). A broader child exclude
// (Ce="a/*") covers a narrower parent exclude (Pe="a/secret"); a narrower child
// exclude does not cover a broader parent one (the child would re-open paths
// the parent denied), so that case is correctly rejected. canonParent/canonChild
// canonicalize each side's patterns against its own granter namespace (PR-8);
// pass the identity function for non-path dimensions (handlers, operations).
func excludesInherited(parentExcludes, childExcludes []string, canonParent, canonChild func(string) string) bool {
	for _, pe := range parentExcludes {
		cpe := canonParent(pe)
		covered := false
		for _, ce := range childExcludes {
			if pathPatternCovers(canonChild(ce), cpe) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

// checkMapAttenuation checks key-level and byte-equality attenuation for
// constraints or allowances CBOR maps.
//
// For constraints (isConstraint=true): child must retain all parent keys.
//   - Parent has key, child doesn't → escalation (key dropped)
//   - Child has key parent doesn't → OK (key added = narrows)
//
// For allowances (isConstraint=false): child must not add keys.
//   - Child has key, parent doesn't → escalation (key added)
//   - Parent has key, child doesn't → OK (key removed = narrows)
//
// For all shared keys: values must be byte-identical.
func checkMapAttenuation(parentRaw, childRaw cbor.RawMessage, isConstraint bool) bool {
	parentMap := decodeCBORMap(parentRaw)
	childMap := decodeCBORMap(childRaw)

	if isConstraint {
		// Constraint: every parent key must exist in child with same value.
		for key, parentVal := range parentMap {
			childVal, ok := childMap[key]
			if !ok {
				return false // Key dropped — escalation.
			}
			if !bytes.Equal(parentVal, childVal) {
				return false // Value changed — deny by default.
			}
		}
	} else {
		// Allowance: every child key must exist in parent with same value.
		for key, childVal := range childMap {
			parentVal, ok := parentMap[key]
			if !ok {
				return false // Key added — escalation.
			}
			if !bytes.Equal(parentVal, childVal) {
				return false // Value changed — deny by default.
			}
		}
	}
	return true
}

// decodeCBORMap decodes a CBOR-encoded map into string→raw-value pairs.
// Returns empty map for nil, empty, or non-map inputs.
func decodeCBORMap(raw cbor.RawMessage) map[string]cbor.RawMessage {
	if len(raw) == 0 {
		return nil
	}
	var m map[string]cbor.RawMessage
	if err := cbor.Unmarshal(raw, &m); err != nil {
		return nil
	}
	return m
}

// clamp bounds created_at by this peer's F + S. A sender passes false (-A A2):
// the bound reads its clock, and the target applies it on arrival.
func checkDelegationCaveats(parent types.CapabilityTokenData, child types.CapabilityTokenData, depth int, clamp bool) error {
	if parent.DelegationCaveats == nil {
		return nil
	}
	caveats := parent.DelegationCaveats

	if caveats.NoDelegation != nil && *caveats.NoDelegation {
		return fmt.Errorf("%w: delegation not allowed", ecerrors.ErrCapabilityDenied)
	}

	if caveats.MaxDelegationDepth != nil {
		if uint64(depth) >= *caveats.MaxDelegationDepth {
			return fmt.Errorf("%w: max delegation depth exceeded", ecerrors.ErrCapabilityDenied)
		}
	}

	if caveats.MaxDelegationTTL != nil {
		// Core rev 3 S-8: under a TTL caveat a link with no expiry has an
		// unbounded TTL, so it is refused (it used to skip the check). The TTL
		// is measured from min(created_at, F + S): the delegator writes
		// created_at, and a future-dated one would otherwise buy any lifetime.
		// Unclamped, it is the link's bytes alone (-A A1).
		if child.ExpiresAt == nil {
			return fmt.Errorf("%w: delegation TTL caveat and the link has no expires_at", ecerrors.ErrCapabilityDenied)
		}
		from := child.CreatedAt
		if bound := FreshnessNow() + Skew(); clamp && from > bound {
			from = bound
		}
		if *child.ExpiresAt > from && *child.ExpiresAt-from > *caveats.MaxDelegationTTL {
			return fmt.Errorf("%w: delegation TTL exceeded", ecerrors.ErrCapabilityDenied)
		}
	}

	return nil
}

// signaturesOver returns every signature entity in included whose target is
// the given hash, in no particular order.
func signaturesOver(target hash.Hash, included map[hash.Hash]entity.Entity) []types.SignatureData {
	var out []types.SignatureData
	for _, ent := range included {
		if ent.Type != types.TypeSignature {
			continue
		}
		sigData, err := types.SignatureDataFromEntity(ent)
		if err != nil {
			continue
		}
		if sigData.Target == target {
			out = append(out, sigData)
		}
	}
	return out
}

// signaturesBy filters sigs to those whose signer is the given identity hash.
func signaturesBy(sigs []types.SignatureData, signer hash.Hash) []types.SignatureData {
	var out []types.SignatureData
	for _, s := range sigs {
		if s.Signer == signer {
			out = append(out, s)
		}
	}
	return out
}

// signatureVerifies is §5.5's signature_verifies (0.8.3.29, F159): true when
// ANY signature in included with this target AND this signer verifies under
// the signer's key. Signatures by other signers, and ones by this signer that
// do not verify, are ignored. included is outside the signed root, so a
// first-match lookup — by target alone, or by target and signer — lets anyone
// who can add to it deny an honest chain. Order-independent and fail-closed.
// Every chain-link, multi-sig constituent and writer-check verification goes
// through it; the request's own signature has the same rule in
// protocol.authenticateRequest (D-5).
func signatureVerifies(target, signerID hash.Hash, signer types.PeerData, included map[hash.Hash]entity.Entity) bool {
	ktByte, ok := signer.KeyTypeByte()
	if !ok {
		return false
	}
	for _, s := range signaturesBy(signaturesOver(target, included), signerID) {
		if crypto.Verify(ktByte, signer.PublicKey, target.Bytes(), s.Signature) {
			return true
		}
	}
	return false
}

// knownDelegationCaveats are the `delegation_caveats` fields go enforces
// (types.DelegationCaveats; checkDelegationCaveats).
var knownDelegationCaveats = map[string]bool{
	"no_delegation":        true,
	"max_delegation_depth": true,
	"max_delegation_ttl":   true,
}

// UnknownDelegationCaveat returns the first `delegation_caveats` field of a
// capability entity that this verifier does not implement, or "" (core rev 3
// S-13). Typed decoding drops unknown map keys silently, so the check reads the
// raw map. A `delegation_caveats` value that is present but not a map returns a
// placeholder, so the caller denies.
func UnknownDelegationCaveat(capEnt entity.Entity) string {
	var top map[string]cbor.RawMessage
	if err := cbor.Unmarshal(capEnt.Data, &top); err != nil {
		return ""
	}
	raw, ok := top["delegation_caveats"]
	if !ok {
		return ""
	}
	var cav map[string]cbor.RawMessage
	if err := cbor.Unmarshal(raw, &cav); err != nil {
		if bytes.Equal(raw, []byte{0xf6}) { // CBOR null: no caveats
			return ""
		}
		return "<unreadable delegation_caveats>"
	}
	keys := make([]string, 0, len(cav))
	for k := range cav {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !knownDelegationCaveats[k] {
			return k
		}
	}
	return ""
}
