package identity

import (
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/attestation"
	"go.entitychurch.org/entity-core-go/ext/quorum"
)

// IdentityVerifyCert is the orchestration entry point per §3.6. Composes
// EXTENSION-ATTESTATION helpers + EXTENSION-QUORUM K-of-N + identity-
// specific predicates to validate an identity-context attestation.
//
// Returns nil on success or an error naming the failing predicate
// (invalid_signature, not_live, authority_revoked, k_of_n_failed,
// wrong_signer, missing_dual_sig, chain_to_quorum_not_found, chain_link_invalid).
//
// Operational invariant per §3.6 / §2.2: identity attestations are NEVER
// routed through V7's verify_capability_chain. This routine is the SOLE
// validator for identity attestations.
func IdentityVerifyCert(
	cs store.ContentStore,
	li store.LocationIndex,
	ix *attestation.Index,
	q *quorum.Handler,
	attHash hash.Hash,
	att types.AttestationData,
) error {
	return identityVerifyCert(cs, li, ix, q, attHash, att, map[hash.Hash]error{})
}

// identityVerifyCert is IdentityVerifyCert with one top-level call's
// verdicts on the links of step 5. §3.6 verifies every link of the chain
// with identity_verify_cert in full, and each of those walks its own chain
// and verifies every link of it again: read literally, an N-attestation
// chain costs 2^N walks (measured at go: 35 s at 18, so a 32-attestation
// chain — the one §9.1's max_depth accepts — did not finish). One
// verification sees one state, so a link's verdict cannot change within
// it; done holds each completed verdict, and the chain costs N walks.
// Only completed verdicts are held, so a call that re-enters itself
// behaves as before.
func identityVerifyCert(
	cs store.ContentStore,
	li store.LocationIndex,
	ix *attestation.Index,
	q *quorum.Handler,
	attHash hash.Hash,
	att types.AttestationData,
	done map[hash.Hash]error,
) error {
	if err, ok := done[attHash]; ok {
		return err
	}
	if verifyCertTap != nil {
		verifyCertTap(attHash)
	}
	err := identityVerifyCertSteps(cs, li, ix, q, attHash, att, done)
	done[attHash] = err
	return err
}

// verifyCertTap, when set, is called each time a verdict is computed
// rather than read from done. nil outside tests.
var verifyCertTap func(hash.Hash)

func identityVerifyCertSteps(
	cs store.ContentStore,
	li store.LocationIndex,
	ix *attestation.Index,
	q *quorum.Handler,
	attHash hash.Hash,
	att types.AttestationData,
	done map[hash.Hash]error,
) error {
	// Step 1: identity-specific structural validation.
	if err := identityStructure(att); err != nil {
		return err
	}
	pol := identityPolicy(cs, li, q)

	// Step 2: liveness (expiration / supersession / self-revocation), under
	// identity's admissible — a successor or revocation counts only if it
	// passes steps 1 and 4 itself (companion DRAFT 3 item 18).
	if !attestation.IsAttestationLiveWith(cs, li, ix, attHash, att, 0, pol) {
		return fmt.Errorf("not_live")
	}

	// Step 3: authority revocation. A revocation counts only if it is
	// verified as its revoker's statement AND its revoker is authorized; an
	// unsigned one naming the authorized revoker's hash decides nothing.
	//
	// go's reading of companion DRAFT 3 item 18, routed to arch: the item
	// applies steps 1 and 4 to the revocation, but step 1 refuses every
	// kind that is not an identity kind and identity_topology_for names no
	// topology for `revocation`, so read literally no revocation would ever
	// count. A revocation is verified as its attesting party's (k-of-n when
	// that party is a quorum — the authorized revoker of a top-level cert).
	for _, revHash := range attestation.FindRevocationsFor(ix, attHash) {
		revRef, err := loadAttestationRef(cs, revHash)
		if err != nil {
			continue
		}
		if !attestation.VerifiedAs(cs, li, ix, revRef, revRef.Data.Attesting) {
			continue
		}
		if !attestation.IsAttestationLiveWith(cs, li, ix, revRef.Hash, revRef.Data, 0, pol) {
			continue
		}
		if IdentityIsAuthorizedRevoker(cs, li, ix, revRef.Data.Attesting, attHash, att) {
			return fmt.Errorf("authority_revoked")
		}
	}

	// Step 4: topology dispatch + signature verification.
	if att.Kind() == types.KindRevocation {
		// A revocation is verified as its attesting party's statement —
		// K-of-N when that party is a quorum, through the attesting-verifier
		// registry on ix, as step 3 verifies one. identity_topology_for's
		// single-sig row checked it with no index, so no revocation by a
		// quorum ever verified as a statement here: nothing ran phase 1 on
		// a local revoke until companion DRAFT 15 item 52, and a synced one
		// at an identity cert path was unbound by the hook.
		if !attestation.VerifiedAs(cs, li, ix, attestation.AttestationRef{Hash: attHash, Data: att}, att.Attesting) {
			return fmt.Errorf("invalid_signature")
		}
	} else if err := identityTopologySignature(cs, li, q, attHash, att); err != nil {
		return err
	}

	// Step 5: chain walk back to quorum (for non-top-level certs), through
	// links identity would accept — never one this reader has seen
	// recovered or retired (companion DRAFT 16 item 57).
	if !quorum.IsQuorumID(cs, li, att.Attesting) {
		terminate := IdentityIsQuorumLink(cs, li)
		find := identityFindAuthorizing(cs, li, ix, q)
		chain, ok := attestation.WalkAttestingChain(attHash, att, terminate, find, 0)
		if !ok {
			return fmt.Errorf("chain_to_quorum_not_found")
		}
		// Validate each link in the chain (excluding self).
		for i := 1; i < len(chain); i++ {
			link := chain[i]
			if err := identityVerifyCert(cs, li, ix, q, link.Hash, link.Data, done); err != nil {
				return fmt.Errorf("chain_link_invalid: %w", err)
			}
		}
	}

	return nil
}

// identityPolicy is identity's authority over liveness and the walk
// (companion DRAFT 3 item 18): a statement counts only if it passes
// identity_verify_cert's steps 1 and 4.
func identityPolicy(cs store.ContentStore, li store.LocationIndex, q *quorum.Handler) attestation.Policy {
	return attestation.Policy{Admissible: func(ref attestation.AttestationRef) bool {
		return identityAdmissible(cs, li, q, ref)
	}}
}

func identityAdmissible(cs store.ContentStore, li store.LocationIndex, q *quorum.Handler, ref attestation.AttestationRef) bool {
	if ref.Data.Kind() == types.KindRevocation {
		// The substrate's default check (verified as its attesting party's)
		// already ran; identity adds no topology for a revocation.
		return true
	}
	return identityStructure(ref.Data) == nil && identityTopologySignature(cs, li, q, ref.Hash, ref.Data) == nil
}

// identityStructure is §3.6 step 1.
func identityStructure(att types.AttestationData) error {
	kind := att.Kind()
	if !isIdentityKind(kind) {
		return fmt.Errorf("not_identity_attestation: kind=%q", kind)
	}
	if kind == types.KindIdentityCert {
		var props types.IdentityCertProperties
		if err := types.DecodeProperties(att.Properties, &props); err != nil {
			return fmt.Errorf("decode identity-cert properties: %w", err)
		}
		if !isValidFunction(props.Function) {
			return fmt.Errorf("invalid_function: %q", props.Function)
		}
		if !isValidMode(props.Mode) {
			return fmt.Errorf("invalid_mode: %q", props.Mode)
		}
	}
	return nil
}

// identityTopologySignature is §3.6 step 4: the signature the attestation's
// topology requires.
func identityTopologySignature(cs store.ContentStore, li store.LocationIndex, q *quorum.Handler, attHash hash.Hash, att types.AttestationData) error {
	topology, err := IdentityTopologyFor(cs, li, q, att)
	if err != nil {
		return fmt.Errorf("topology: %w", err)
	}
	switch topology.Mode {
	case TopologyKOfN:
		if _, ok := quorum.VerifyKOfNSignatures(cs, li, attHash, topology.Signers, topology.Threshold); !ok {
			return fmt.Errorf("k_of_n_failed")
		}
	case TopologySingle:
		if att.Attesting != topology.ExpectedSigner {
			return fmt.Errorf("wrong_signer")
		}
		if !attestation.VerifyAttestationSignature(cs, li, nil, attHash, att) {
			return fmt.Errorf("invalid_signature")
		}
	case TopologyDual:
		for _, signer := range topology.Signers {
			if !attestation.VerifySpecificSigner(cs, li, attHash, signer) {
				return fmt.Errorf("missing_dual_sig: %s", signer)
			}
		}
	}
	return nil
}

// isIdentityKind returns true for the four kinds identity owns plus the
// universal "revocation" kind (which identity processes via authority-
// revocation rules per §3.6).
func isIdentityKind(kind string) bool {
	switch kind {
	case types.KindIdentityCert,
		types.KindIdentityRotationHandoff,
		types.KindIdentityRotationRecovery,
		types.KindIdentityRetirement,
		types.KindRevocation:
		return true
	}
	return false
}

// isValidFunction returns true for standard cert functions defined by
// identity. App-defined functions are accepted via the "any string"
// fallback per §3.6 valid_functions; identity_verify_cert's check is
// "function is in valid_functions() OR function is an app-defined string"
// — apps that ship custom functions declare them in their own validator.
//
// For now we accept any non-empty string; future tightening can plug an
// app-defined-function registry here.
func isValidFunction(function string) bool {
	if function == "" {
		return false
	}
	switch function {
	case types.FunctionController, types.FunctionAgent, types.FunctionIdentifier:
		return true
	}
	// App-defined: accepted by default.
	return true
}

// isValidMode returns true for the four standard publication modes.
func isValidMode(mode string) bool {
	switch mode {
	case types.ModeInternal, types.ModePublic, types.ModePerRelationship, types.ModeEmbedded:
		return true
	}
	return false
}

// validModesForFunction returns the spec §4.2 per-function valid-modes list
// for an identity-cert. attestingIsQuorum is true when properties.attesting
// resolves to a system/quorum entity (top-level controller); false when it
// resolves to another controller's peer key (sub-controller chain).
//
//	controller (top-level):  {public, internal}
//	controller (sub):        {internal}
//	agent:                   {internal, public, per-relationship, embedded}
//	identifier:              {internal}    (4-key advanced only)
//	app-defined:             nil  (caller accepts any; apps document their own)
//
// Per PROPOSAL-IDENTITY-COMPOSITION-CLEANUP §PI-11. Returns nil for
// app-defined functions to signal "no enforcement here".
func validModesForFunction(function string, attestingIsQuorum bool) []string {
	switch function {
	case types.FunctionController:
		if attestingIsQuorum {
			return []string{types.ModePublic, types.ModeInternal}
		}
		return []string{types.ModeInternal}
	case types.FunctionAgent:
		return []string{types.ModeInternal, types.ModePublic, types.ModePerRelationship, types.ModeEmbedded}
	case types.FunctionIdentifier:
		return []string{types.ModeInternal}
	}
	// App-defined function: no enforcement.
	return nil
}

// modeAllowedForFunction reports whether mode is in validModesForFunction.
// Returns true unconditionally for app-defined functions (whose valid-modes
// list is nil).
func modeAllowedForFunction(mode, function string, attestingIsQuorum bool) bool {
	allowed := validModesForFunction(function, attestingIsQuorum)
	if allowed == nil {
		return true
	}
	for _, m := range allowed {
		if m == mode {
			return true
		}
	}
	return false
}

// loadAttestationRef fetches an attestation entity by hash and returns it
// paired with its content hash.
func loadAttestationRef(cs store.ContentStore, h hash.Hash) (attestation.AttestationRef, error) {
	ent, ok := cs.Get(h)
	if !ok {
		return attestation.AttestationRef{}, fmt.Errorf("attestation not found: %s", h)
	}
	if ent.Type != types.TypeAttestation {
		return attestation.AttestationRef{}, fmt.Errorf("not a system/attestation: %s", h)
	}
	att, err := types.AttestationDataFromEntity(ent)
	if err != nil {
		return attestation.AttestationRef{}, err
	}
	return attestation.AttestationRef{Hash: h, Data: att}, nil
}

// nowMillis returns the current epoch-millisecond timestamp. Used by
// liveness predicates that don't take an as_of parameter.
func nowMillis() uint64 {
	return uint64(time.Now().UnixMilli())
}
