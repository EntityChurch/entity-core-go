package attestation

import (
	"context"
	"time"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// IsAttestationLive performs the composite liveness check per §4.3:
// not expired, not superseded (by a live successor in the forward chain),
// not self-revoked.
//
// asOf is an optional epoch-millisecond timestamp for time-traveling
// validation; pass 0 to use the current wall-clock time. Recursion uses the
// same asOf when checking successors and revocations.
//
// Self-revocation only is checked here. Authority-revocation rules (where a
// non-self peer revokes the attestation) are consumer-specific and are
// applied on top via FindRevocationsFor + the consumer's authority predicate
// per §4.4.
//
// Implementation note (transitive supersession). The §4.3 pseudocode reads
// as a direct-successor recursion: "if any direct successor is itself live,
// I'm dead." That phrasing is bistable on chains > 2 — for a0 → a1 → a2
// (all good), a1 looks dead because a2 supersedes it, which makes a0 think
// it's not superseded (its only successor a1 returned false). The right
// interpretation per Python's review and Go's joint reading is "I'm dead
// iff any non-revoked, non-expired transitive descendant exists in my
// forward chain" — i.e., walk forward until we find an effectively-live
// node anywhere down the supersedes graph. Tracked as SI-2 in
// docs/validation/spec-issues/IDENTITY-V3.2-MIGRATION-SPEC-ISSUES.md.
func IsAttestationLive(
	cs store.ContentStore,
	li store.LocationIndex,
	ix *Index,
	attHash hash.Hash,
	att types.AttestationData,
	asOf uint64,
) bool {
	return IsAttestationLiveWith(cs, li, ix, attHash, att, asOf, Policy{})
}

// IsAttestationLiveWith is IsAttestationLive under a consumer's Policy
// (companion DRAFT 3 item 15). A successor or a revocation counts toward
// liveness only if it is admissible; a successor also only if it is the
// statement of the party entitled to supersede, and a self-revocation only
// if it is verified as att's attesting party's. The case it closes: an
// unsigned entity naming `supersedes: X` killed X, and an unsigned
// self-revocation of a successor killed it — which, through predecessor
// revival, brought the rotated-away predecessor and its key back to life.
func IsAttestationLiveWith(
	cs store.ContentStore,
	li store.LocationIndex,
	ix *Index,
	attHash hash.Hash,
	att types.AttestationData,
	asOf uint64,
	p Policy,
) bool {
	return IsAttestationLiveCtx(context.Background(), cs, li, ix, attHash, att, asOf, p)
}

// IsAttestationLiveCtx is IsAttestationLiveWith under the caller's context,
// which reaches every verification liveness makes (companion DRAFT 10 item
// 26). A signer resolver that runs liveness passes the context it received,
// so the recursion bound of the resolution it is part of spans the hop.
func IsAttestationLiveCtx(
	ctx context.Context,
	cs store.ContentStore,
	li store.LocationIndex,
	ix *Index,
	attHash hash.Hash,
	att types.AttestationData,
	asOf uint64,
	p Policy,
) bool {
	now := asOf
	if now == 0 {
		now = uint64(time.Now().UnixMilli())
	}
	r := reader{ctx: ctx, cs: cs, li: li, ix: ix, asOf: asOf, p: p}
	return r.liveAt(AttestationRef{Hash: attHash, Data: att}, now)
}

// liveAt is §4.3's composite at now, with every verification at r.asOf.
func (r reader) liveAt(self AttestationRef, now uint64) bool {
	if !shallowEffective(self.Data, now) {
		return false
	}
	// Transitive supersession: dead iff a descendant reached through
	// successors that count is itself effectively live.
	if r.hasEffectivelyLiveDescendant(self, now) {
		return false
	}
	// Self-revocation: dead iff a still-live revocation of it counts as
	// att.Attesting's own.
	for _, revHash := range FindRevocationsFor(r.ix, self.Hash) {
		rev, err := loadAttestation(r.cs, revHash)
		if err != nil {
			continue
		}
		revRef := AttestationRef{Hash: revHash, Data: rev}
		if !r.selfRevokes(self, revRef) {
			continue
		}
		if r.liveAt(revRef, now) {
			return false
		}
	}
	return true
}

// shallowEffective returns true iff the attestation passes the
// expiration / not_before time checks at `now`. Used to break the
// supersession-revocation recursion cycle while preserving the spec's
// composite intent.
func shallowEffective(att types.AttestationData, now uint64) bool {
	if att.NotBefore != nil && now < *att.NotBefore {
		return false
	}
	if att.ExpiresAt != nil && now >= *att.ExpiresAt {
		return false
	}
	return true
}

// hasEffectivelyLiveDescendant walks the supersedes-DAG forward from root
// and returns true iff any reachable descendant is itself effectively live
// (passes the full IsAttestationLive predicate). The walk is bounded by
// the visited set; the supersedes graph is acyclic by content-hash
// uniqueness, so no cycle can form.
//
// Termination: each `IsAttestationLive` call on a descendant `succ` opens
// its own walk over `succ`'s descendants, but the visited set is
// per-outer-call — that's intentional. The bounded depth comes from the
// finite forward chain length. Realistic deployments have chain depth ≪
// 32 (the §5.1 max_depth default).
func (r reader) hasEffectivelyLiveDescendant(root AttestationRef, now uint64) bool {
	visited := make(map[hash.Hash]struct{})
	var walk func(cur AttestationRef) bool
	walk = func(cur AttestationRef) bool {
		for _, succHash := range r.ix.FindBySupersedes(cur.Hash) {
			if _, seen := visited[succHash]; seen {
				continue
			}
			visited[succHash] = struct{}{}
			succ, err := loadAttestation(r.cs, succHash)
			if err != nil {
				continue
			}
			succRef := AttestationRef{Hash: succHash, Data: succ}
			// A successor that does not count supersedes nothing, and
			// neither do its descendants through it.
			if !r.supersedes(cur, succRef) {
				continue
			}
			if r.liveAt(succRef, now) {
				return true
			}
			// succ is dead — descend into its forward chain in case any
			// further descendant is effectively live (the rescuing-grandchild
			// case the spec's literal pseudocode mishandles).
			if walk(succRef) {
				return true
			}
		}
		return false
	}
	return walk(root)
}
