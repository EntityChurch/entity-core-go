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

// VerifyChainForRevoke is §6.2 case (b)'s chain predicate (core rev 5 S-7):
// the target's chain verifies to this peer "by signature and root", which is
// exactly three checks — every link's signature verifies against its granter
// (a multi-granter root's against its threshold), each link's granter is its
// parent's grantee, and the root is rooted at this peer (§5.5 M6 for a
// multi-granter root). Expiry, revocation, attenuation, caveats and
// representability are NOT checked: a revocation only shrinks authority, and
// refusing to revoke a malformed or dead link is the one outcome that keeps it
// alive. Each link is resolved from `included` by its parent hash and every
// key is bound to its recomputed content hash first, so a forged ancestor
// naming the author as granter cannot pass.
func VerifyChainForRevoke(capEntity entity.Entity, included map[hash.Hash]entity.Entity, localPeerID crypto.PeerID) error {
	if err := entity.VerifyIncludedKeyBinding(included); err != nil {
		return fmt.Errorf("%w: %v", ecerrors.ErrCapabilityDenied, err)
	}
	chain, err := CollectAuthorityChain(capEntity, IncludedResolver(included))
	if err != nil {
		if errors.Is(err, ecerrors.ErrChainTooDeep) {
			return err
		}
		return fmt.Errorf("%w: %v", ecerrors.ErrCapabilityDenied, err)
	}
	for i, current := range chain {
		capData, err := types.CapabilityTokenDataFromEntity(current)
		if err != nil {
			return fmt.Errorf("%w: invalid capability data: %v", ecerrors.ErrCapabilityDenied, err)
		}
		if err := verifyLinkSignatures(current, capData, included); err != nil {
			return err
		}
		if i == len(chain)-1 {
			return verifyRootGranter(current, capData, included, localPeerID)
		}
		granter, single := capData.Granter.SingleHash()
		if !single {
			return fmt.Errorf("%w: non-root capability has a multi-granter granter", ecerrors.ErrCapabilityDenied)
		}
		parentData, err := types.CapabilityTokenDataFromEntity(chain[i+1])
		if err != nil {
			return fmt.Errorf("%w: invalid parent capability: %v", ecerrors.ErrCapabilityDenied, err)
		}
		if parentData.Grantee != granter {
			return fmt.Errorf("%w: parent grantee != current granter", ecerrors.ErrCapabilityDenied)
		}
	}
	return nil
}

// WithdrawalLocal is what VerifyWithdrawal needs to know about the local peer.
type WithdrawalLocal struct {
	PeerID   crypto.PeerID
	Identity hash.Hash // the content hash of the local peer's system/peer
	// GroupHeld reports whether this peer holds mg's group (GroupHeld).
	GroupHeld func(mg types.MultiGranter) bool
	// SignedHere reports whether a signature by this peer over root is bound
	// in its own tree. A signature in `included` is checked separately.
	SignedHere func(root hash.Hash) bool
}

// VerifyWithdrawal is the acceptance rule for a multi-granter constituent's
// withdrawal of its own signature (core S-7 — rev 5, as amended by rev 6 and
// rev 7). It does not wait for the root to reach `threshold`. It is accepted
// when:
//
//   - the target is a multi-granter root whose `audience` is the local peer's
//     system/peer (rev 6);
//   - the author is in `signers`, and its own signature on the root verifies;
//   - and the local peer HOLDS the root's group, or has itself SIGNED the
//     root (rev 7 R-4/G-5 — for every withdrawal, not only pre-threshold). A
//     peer signs only a held group (S-11 (1)), so its signature stands for
//     the group if the operator later unbinds it; a root with neither confers
//     nothing here and gets no durable write.
//
// Who pays is not decided here: a withdrawal is charged to the withdrawing
// constituent, always (rev 7).
func VerifyWithdrawal(root entity.Entity, author hash.Hash, included map[hash.Hash]entity.Entity, local WithdrawalLocal) error {
	if err := entity.VerifyIncludedKeyBinding(included); err != nil {
		return fmt.Errorf("%w: %v", ecerrors.ErrCapabilityDenied, err)
	}
	data, err := types.CapabilityTokenDataFromEntity(root)
	if err != nil {
		return fmt.Errorf("%w: invalid capability data: %v", ecerrors.ErrCapabilityDenied, err)
	}
	mg, multi := data.Granter.Multi()
	if !multi || data.Parent != nil {
		return fmt.Errorf("%w: a withdrawal's target is a multi-granter root", ecerrors.ErrCapabilityDenied)
	}
	if local.Identity.IsZero() || mg.Audience != local.Identity {
		return fmt.Errorf("%w: withdrawal: the root's audience is not this peer's system/peer", ecerrors.ErrCapabilityDenied)
	}
	if !mg.HasSigner(author) {
		return fmt.Errorf("%w: withdrawal: the author is not in signers", ecerrors.ErrCapabilityDenied)
	}
	if !signerSignedIncluded(root.ContentHash, author, included) {
		return fmt.Errorf("%w: withdrawal: the author's own signature on the root does not verify", ecerrors.ErrCapabilityDenied)
	}
	if local.GroupHeld != nil && local.GroupHeld(mg) {
		return nil
	}
	if mg.HasSigner(local.Identity) && signerSignedIncluded(root.ContentHash, local.Identity, included) {
		return nil
	}
	if local.SignedHere != nil && local.SignedHere(root.ContentHash) {
		return nil
	}
	return fmt.Errorf("%w: withdrawal: this peer neither holds the root's group nor has signed the root (rev 7 S-7)", ecerrors.ErrCapabilityDenied)
}

// signerSignedIncluded reports whether ANY system/signature in `included` by
// signer over target verifies against signer's identity (also from
// `included`). Every candidate is tried, so a junk signature beside the real
// one cannot suppress it.
func signerSignedIncluded(target, signer hash.Hash, included map[hash.Hash]entity.Entity) bool {
	idEnt, ok := included[signer]
	if !ok {
		return false
	}
	idData, err := types.PeerDataFromEntity(idEnt)
	if err != nil {
		return false
	}
	kt, ok := idData.KeyTypeByte()
	if !ok {
		return false
	}
	for _, e := range included {
		if e.Type != types.TypeSignature {
			continue
		}
		sd, err := types.SignatureDataFromEntity(e)
		if err != nil || sd.Target != target || sd.Signer != signer {
			continue
		}
		if crypto.Verify(kt, idData.PublicKey, target.Bytes(), sd.Signature) {
			return true
		}
	}
	return false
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
	return verifyChain(capEntity, included, localPeerID, true)
}

// VerifyChainStructure is VerifyChain without the per-link validity step:
// S-5's chain step (core rev 7 G-1 — chain → scope → validity → revocation,
// each its own step). A caller that uses it MUST apply ChainValidity after
// its scope check, so an expired capability presented outside its scope is
// capability_denied at every seat.
func VerifyChainStructure(capEntity entity.Entity, included map[hash.Hash]entity.Entity, localPeerID crypto.PeerID) error {
	return verifyChain(capEntity, included, localPeerID, false)
}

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
		return fmt.Errorf("%w: %w: cap %s (start − S > F)", ecerrors.ErrCapabilityDenied, ecerrors.ErrCapabilityNotYetValid, h)
	case PastEnd:
		return fmt.Errorf("%w: %w: cap %s (F ≥ end + S, or an empty interval)", ecerrors.ErrCapabilityDenied, ecerrors.ErrCapabilityExpired, h)
	}
	if capData.CreatedAt > f+s {
		return fmt.Errorf("%w: %w: cap %s is future-dated (created_at > F + S)", ecerrors.ErrCapabilityDenied, ecerrors.ErrCapabilityNotYetValid, h)
	}
	return nil
}

func verifyChain(capEntity entity.Entity, included map[hash.Hash]entity.Entity, localPeerID crypto.PeerID, validity bool) error {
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
		if errors.Is(err, ecerrors.ErrChainTooDeep) {
			return err
		}
		return fmt.Errorf("%w: %v", ecerrors.ErrCapabilityDenied, err)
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
		if validity {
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
		if err := checkDelegationCaveats(parentData, capData, i); err != nil {
			return err
		}
	}
	return nil
}

// verifyLinkSignatures runs Site 1: per-link signature verification (M4).
// For single-sig granters it finds the one signature and verifies it. For
// multi-sig granters it runs the K-of-N inner loop with deduplication and
// short-circuits at threshold.
func verifyLinkSignatures(current entity.Entity, capData types.CapabilityTokenData, included map[hash.Hash]entity.Entity) error {
	if granterHash, single := capData.Granter.SingleHash(); single {
		sigEntity, ok := findSignatureForTarget(current.ContentHash, included)
		if !ok {
			return fmt.Errorf("%w: no signature found for capability %s", ecerrors.ErrCapabilityDenied, current.ContentHash)
		}
		sigData, err := types.SignatureDataFromEntity(sigEntity)
		if err != nil {
			return fmt.Errorf("%w: invalid signature data: %v", ecerrors.ErrCapabilityDenied, err)
		}
		if sigData.Signer != granterHash {
			return fmt.Errorf("%w: signer %s != granter %s", ecerrors.ErrCapabilityDenied, sigData.Signer, granterHash)
		}
		granterEntity, ok := included[granterHash]
		if !ok {
			return fmt.Errorf("%w: granter identity not found", ecerrors.ErrCapabilityDenied)
		}
		granterData, err := types.PeerDataFromEntity(granterEntity)
		if err != nil {
			return fmt.Errorf("%w: invalid granter identity: %v", ecerrors.ErrCapabilityDenied, err)
		}
		ktByte, ktOK := granterData.KeyTypeByte()
		if !ktOK {
			return fmt.Errorf("%w: granter key_type %q not supported", ecerrors.ErrAuthenticationFailed, granterData.KeyType)
		}
		if !crypto.Verify(ktByte, granterData.PublicKey, current.ContentHash.Bytes(), sigData.Signature) {
			return fmt.Errorf("%w: signature verification failed", ecerrors.ErrAuthenticationFailed)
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
		candidateIdentity, ok := included[candidate]
		if !ok {
			continue
		}
		idData, err := types.PeerDataFromEntity(candidateIdentity)
		if err != nil {
			continue
		}
		sigEntity, ok := findSignatureBySigner(current.ContentHash, candidate, included)
		if !ok {
			continue
		}
		sigData, err := types.SignatureDataFromEntity(sigEntity)
		if err != nil {
			continue
		}
		ktByte, ktOK := idData.KeyTypeByte()
		if !ktOK {
			continue
		}
		if !crypto.Verify(ktByte, idData.PublicKey, current.ContentHash.Bytes(), sigData.Signature) {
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

	// Multi-sig root (core rev 4 §5.5 M6): valid only where local_peer_id =
	// audience, the audience is a member of signers, and the local peer has
	// signed. Site 3 runs before Site 1 in V7 §5.5 ordering; this branch does
	// its own signature verification rather than depending on Site 1's loop.
	// Core rev 6: `audience` is a system/hash — the content hash of the
	// local peer's system/peer. The local constituent is the signer whose key
	// derives local_peer_id; the root is valid here only if that signer IS
	// the audience.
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
		if candidate != multi.Audience {
			return fmt.Errorf("%w: multi-granter root's audience is not this peer's system/peer (rev 6 M6: valid at one peer only)", ecerrors.ErrCapabilityDenied)
		}
		// This candidate is the local peer. Confirm they actually signed.
		sigEntity, ok := findSignatureBySigner(root.ContentHash, candidate, included)
		if !ok {
			continue
		}
		sigData, err := types.SignatureDataFromEntity(sigEntity)
		if err != nil {
			continue
		}
		if crypto.Verify(ktByte, idData.PublicKey, root.ContentHash.Bytes(), sigData.Signature) {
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

	// Child expiration must not exceed parent's.
	if parent.ExpiresAt != nil {
		if child.ExpiresAt == nil {
			return false
		}
		if *child.ExpiresAt > *parent.ExpiresAt {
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

func checkDelegationCaveats(parent types.CapabilityTokenData, child types.CapabilityTokenData, depth int) error {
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
		if child.ExpiresAt == nil {
			return fmt.Errorf("%w: delegation TTL caveat and the link has no expires_at", ecerrors.ErrCapabilityDenied)
		}
		from := child.CreatedAt
		if bound := FreshnessNow() + Skew(); from > bound {
			from = bound
		}
		if *child.ExpiresAt > from && *child.ExpiresAt-from > *caveats.MaxDelegationTTL {
			return fmt.Errorf("%w: delegation TTL exceeded", ecerrors.ErrCapabilityDenied)
		}
	}

	return nil
}

// findSignatureForTarget looks for a signature entity that targets the given hash.
func findSignatureForTarget(target hash.Hash, included map[hash.Hash]entity.Entity) (entity.Entity, bool) {
	for _, ent := range included {
		if ent.Type != types.TypeSignature {
			continue
		}
		sigData, err := types.SignatureDataFromEntity(ent)
		if err != nil {
			continue
		}
		if sigData.Target == target {
			return ent, true
		}
	}
	return entity.Entity{}, false
}

// findSignatureBySigner looks for a signature entity that targets the given
// hash AND was produced by the given signer identity. Used on the multi-sig
// path where multiple constituents sign the same target — see
// PROPOSAL-MULTISIG-CORE-PRIMITIVE §4.0.
func findSignatureBySigner(target hash.Hash, signer hash.Hash, included map[hash.Hash]entity.Entity) (entity.Entity, bool) {
	for _, ent := range included {
		if ent.Type != types.TypeSignature {
			continue
		}
		sigData, err := types.SignatureDataFromEntity(ent)
		if err != nil {
			continue
		}
		if sigData.Target == target && sigData.Signer == signer {
			return ent, true
		}
	}
	return entity.Entity{}, false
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
