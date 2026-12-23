package identity

import (
	"context"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/crypto"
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
func makeIdentityResolvedResolver(att *attestation.Handler, q *quorum.Handler, peer func() crypto.PeerID) quorum.SignerResolver {
	return func(ctx context.Context, identityRef hash.Hash, cs store.ContentStore, li store.LocationIndex, asOf uint64) (hash.Hash, error) {
		self := peer()
		quorumID := identityRef
		// The holders of controller under the quorum at asOf (repair set
		// §7.12): a top-level controller cert, a recovery of one, or a
		// handoff descending from either. Until cut G only the quorum's own
		// statements were read, so after a graceful roll this answered the
		// old key while every contact had moved to the new one (§9.4).
		//
		// A root counts only if it is verified as the identity's statement:
		// K-of-N by its quorum at asOf, through the default verifier
		// (companion DRAFT 3 item 15, DRAFT 10 item 26); one unsigned cert
		// naming any key would otherwise be the member's controller in every
		// group the member belongs to. ctx carries this resolution's bound
		// into the verifier and the liveness check (DRAFT 11 item 29), so
		// liveness here reads the default policy, which takes ctx, and not
		// identity's admissible, which does not. A recovered or retired
		// statement is not current (companion DRAFT 16 item 57).
		live := functionHolders(holderRead{ctx: ctx, asOf: asOf, ended: true, ctxOnly: true},
			cs, li, self, att.Index(), q, quorumID, types.FunctionController)
		if len(live.heads) == 0 {
			return hash.Hash{}, fmt.Errorf("identity_not_found_or_no_controller: %s", quorumID)
		}
		// Multi-controller deterministic tie-break: lowest content_hash
		// among the holders (§3.2; two handoffs of one statement are two
		// holders, §7.12 rule 4).
		best := live.heads[0].ref
		for _, c := range live.heads[1:] {
			if hashLess(c.ref.Hash, best.Hash) {
				best = c.ref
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
