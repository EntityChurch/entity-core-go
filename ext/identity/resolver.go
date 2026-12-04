package identity

import (
	"context"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/attestation"
	"go.entitychurch.org/entity-core-go/ext/quorum"
)

// makeIdentityResolvedResolver returns a SignerResolver for the
// "identity-resolved" mode per §6.1. Given an identity reference
// (treated as the trusts_quorum hash for the referenced identity), walks
// the cert graph to the top-level controller live at asOf and returns its
// peer hash.
//
// Honors the asOf parameter per EXTENSION-QUORUM v1.1 §5.2: when asOf is
// 0 the resolver returns the current controller; otherwise it returns the
// controller live at asOf. This enables mid-flight signing across a
// controller rotation in group quorums — a quorum-update signed before
// the rotation validates against the prior controller.
//
// The deterministic tie-break across multi-controller deployments uses
// lowest content_hash per §3.2's resolve_controller_for_grants algorithm.
func makeIdentityResolvedResolver(att *attestation.Handler, q *quorum.Handler) quorum.SignerResolver {
	return func(ctx context.Context, identityRef hash.Hash, cs store.ContentStore, li store.LocationIndex, asOf uint64) (hash.Hash, error) {
		quorumID := identityRef
		ix := att.Index()
		// Find live (at asOf) top-level controller certs whose attesting==quorum_id.
		// Per v3.3 SI-13, the predicate uses IdentityConfersFunction so
		// rotation-handoff / rotation-recovery attestations that inherit the
		// controller function from their target_cert are also included as
		// chain-walk candidates.
		candidates := attestation.FindAttestationsBy(cs, ix, quorumID, func(_ hash.Hash, a types.AttestationData) bool {
			return IdentityConfersFunction(cs, a, types.FunctionController)
		})
		var live []attestation.AttestationRef
		for _, c := range candidates {
			// A controller cert counts only if it is verified as the
			// identity's statement: K-of-N by its quorum, through the default
			// verifier (companion DRAFT 3 item 15, DRAFT 10 item 26). §3.6's
			// walk_cert_chain_to_current_controller filters on liveness
			// alone, and liveness does not verify a statement's own
			// signature, so built as written one unsigned cert naming any
			// key made it the member's controller in every group the member
			// belongs to (routed to arch with go's DRAFT 11 packet). ctx
			// carries this resolution's bound into the verifier and the
			// liveness check (DRAFT 11 item 29).
			if !attestation.VerifiedAsAt(ctx, cs, li, ix, c, quorumID, asOf) {
				continue
			}
			// A recovered or retired controller is not current (companion
			// DRAFT 16 item 57): a recovery carries target_cert, not
			// supersedes, so both the target and the recovery were live
			// here and the lowest hash answered the compromised key about
			// half the time.
			if endedUnder(cs, li, ix, q, c.Hash, quorumID) {
				continue
			}
			if attestation.IsAttestationLiveCtx(ctx, cs, li, ix, c.Hash, c.Data, asOf, attestation.Policy{}) {
				live = append(live, c)
			}
		}
		if len(live) == 0 {
			return hash.Hash{}, fmt.Errorf("identity_not_found_or_no_controller: %s", quorumID)
		}
		// Multi-controller deterministic tie-break: lowest content_hash.
		best := live[0]
		for _, c := range live[1:] {
			if hashLess(c.Hash, best.Hash) {
				best = c
			}
		}
		return best.Data.Attested, nil
	}
}

// hashLess provides deterministic ordering for tie-break per §3.2 (lowest
// content_hash). Replicated here to avoid exporting from the substrate.
func hashLess(a, b hash.Hash) bool {
	ab := a.Bytes()
	bb := b.Bytes()
	for i := 0; i < len(ab) && i < len(bb); i++ {
		if ab[i] != bb[i] {
			return ab[i] < bb[i]
		}
	}
	return len(ab) < len(bb)
}
