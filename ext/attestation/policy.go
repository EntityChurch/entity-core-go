package attestation

import (
	"context"
	"errors"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Policy is the authority a consumer applies to liveness and to the chain
// walk (the post-0.8.3.30 C extension companion DRAFT 3, items 15–18). The
// substrate does not choose the authority policy, and it never counts an
// unverified statement: a successor or a revocation that is not admissible
// changes nothing, and an inadmissible attestation is never a chain link.
//
// A zero Policy is the default: every statement must be verified as its own
// `attesting` party's (by that party's kind, VerifiedAsAt), a successor as the
// superseded attestation's `attesting` party's, and a self-revocation as the
// revoked attestation's `attesting` party's. A consumer MAY narrow Admissible; it
// never widens it, because the default admissible check is always applied
// first.
type Policy struct {
	// Admissible narrows which statements count. It runs after the default
	// check (verified as its own attesting party's), never instead of it.
	Admissible func(ref AttestationRef) bool

	// MaySupersede names the party entitled to supersede an attestation,
	// when it is not the superseded attestation's own `attesting`
	// (QUORUM §3.3's previous signer set, via the registered verifier).
	MaySupersede func(superseded, successor AttestationRef) bool
}

// AttestingVerifier verifies a statement as a party's when that party is not
// a system/peer (companion DRAFT 10 item 26, EXTENSION-ATTESTATION §4.0's
// register_attesting_verifier, in EXTENSION-QUORUM §5.2's shape). Claims
// says whether the party is this verifier's to judge; Verify says whether
// ref is verified as party's statement at asOf (0 = now). Both MUST be
// deterministic and side-effect-free.
//
// ctx is the reader's: a verifier that resolves state which can itself run
// liveness (a quorum's signer set) passes it on, so a recursion bound the
// resolution carries spans this hop as well. Without it, a statement whose
// verification needs the set it is an input to recurses until the stack
// overflows.
type AttestingVerifier struct {
	Claims func(ctx context.Context, cs store.ContentStore, li store.LocationIndex, party hash.Hash) bool
	Verify func(ctx context.Context, cs store.ContentStore, li store.LocationIndex, ref AttestationRef, party hash.Hash, asOf uint64) bool
}

// ErrVerifierAlreadyRegistered is register_attesting_verifier's
// `verifier_already_registered`: a name registers once, and is never
// silently replaced.
var ErrVerifierAlreadyRegistered = errors.New("verifier_already_registered")

type namedVerifier struct {
	name string
	v    AttestingVerifier
}

// RegisterAttestingVerifier registers v under name on this peer's index, so
// every reader of this peer's attestation graph — the default admissible,
// liveness, the walk and attestation:verify — verifies the parties v claims
// through v. ext/quorum registers one at setup.
func (ix *Index) RegisterAttestingVerifier(name string, v AttestingVerifier) error {
	if v.Claims == nil || v.Verify == nil {
		return fmt.Errorf("attesting verifier %q: claims and verify are required", name)
	}
	ix.mu.Lock()
	defer ix.mu.Unlock()
	for _, r := range ix.verifiers {
		if r.name == name {
			return ErrVerifierAlreadyRegistered
		}
	}
	ix.verifiers = append(ix.verifiers, namedVerifier{name: name, v: v})
	return nil
}

func (ix *Index) attestingVerifiers() []namedVerifier {
	if ix == nil {
		return nil
	}
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	return append([]namedVerifier(nil), ix.verifiers...)
}

// isPeerParty is resolve_peer for a party: a system/peer entity the content
// store holds under that hash.
func isPeerParty(cs store.ContentStore, party hash.Hash) bool {
	ent, ok := cs.Get(party)
	return ok && ent.Type == types.TypePeer && ent.ContentHash == party
}

// VerifiedAs reports whether ref is verified as party's statement, now.
func VerifiedAs(cs store.ContentStore, li store.LocationIndex, ix *Index, ref AttestationRef, party hash.Hash) bool {
	return VerifiedAsAt(context.Background(), cs, li, ix, ref, party, 0)
}

// VerifiedAsAt is verify_attestation_signature by the party's kind
// (companion DRAFT 10 item 26): a party resolve_peer resolves is verified by
// the single-signer read recipe at its invariant pointer; any other party by
// the one verifier that claims it. A party no verifier claims is not
// verified, and neither is a party two verifiers claim: the reader does not
// pick.
func VerifiedAsAt(ctx context.Context, cs store.ContentStore, li store.LocationIndex, ix *Index, ref AttestationRef, party hash.Hash, asOf uint64) bool {
	if isPeerParty(cs, party) {
		return VerifySpecificSigner(cs, li, ref.Hash, party)
	}
	var claimant *AttestingVerifier
	for _, r := range ix.attestingVerifiers() {
		if !r.v.Claims(ctx, cs, li, party) {
			continue
		}
		if claimant != nil {
			return false
		}
		v := r.v
		claimant = &v
	}
	return claimant != nil && claimant.Verify(ctx, cs, li, ref, party, asOf)
}

// reader is one liveness or walk evaluation: the reader's context and as_of
// (0 = now) reach every verification it makes.
type reader struct {
	ctx  context.Context
	cs   store.ContentStore
	li   store.LocationIndex
	ix   *Index
	asOf uint64
	p    Policy
}

func (r reader) verifiedAs(ref AttestationRef, party hash.Hash) bool {
	return VerifiedAsAt(r.ctx, r.cs, r.li, r.ix, ref, party, r.asOf)
}

// admissible is the default check — ref verified as its own attesting
// party's — then the consumer's narrowing.
func (r reader) admissible(ref AttestationRef) bool {
	if !r.verifiedAs(ref, ref.Data.Attesting) {
		return false
	}
	return r.p.Admissible == nil || r.p.Admissible(ref)
}

// supersedes reports whether successor counts as superseding superseded:
// the statement of the party entitled to supersede it, verified once.
//
// Entitlement is tested before any verifier runs (companion DRAFT 11 item
// 29): under the default, a successor whose attesting is not the superseded
// attestation's attesting is not a candidate. A field comparison can
// exclude a statement and never admits one — the verification that follows
// is what admits it. Verifying first ran a third party's verifier on a
// statement it was never entitled to make: an unsigned {attesting: G,
// supersedes: C}, C a member controller's cert, re-entered G's own
// resolution.
func (r reader) supersedes(superseded, successor AttestationRef) bool {
	if r.p.MaySupersede == nil && successor.Data.Attesting != superseded.Data.Attesting {
		return false
	}
	if !r.admissible(successor) {
		return false
	}
	if r.p.MaySupersede != nil {
		return r.p.MaySupersede(superseded, successor)
	}
	return true
}

// selfRevokes reports whether rev counts as att's self-revocation: stated by
// att's attesting party — tested first, before any verifier (item 29) — and
// admissible, which verifies it as that party's.
func (r reader) selfRevokes(att, rev AttestationRef) bool {
	if rev.Data.Attesting != att.Data.Attesting {
		return false
	}
	return r.admissible(rev)
}
