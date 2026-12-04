package attestation

import (
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
)

// Policy is the authority a consumer applies to liveness and to the chain
// walk (the post-0.8.3.30 C extension companion DRAFT 3, items 15–18). The
// substrate does not choose the authority policy, and it never counts an
// unverified statement: a successor or a revocation that is not admissible
// changes nothing, and an inadmissible attestation is never a chain link.
//
// A zero Policy is the default: every statement must be verified as its own
// `attesting` party's, a successor must be verified as the superseded
// attestation's `attesting` party's, and a self-revocation as the revoked
// attestation's `attesting` party's. A consumer MAY narrow Admissible; it
// never widens it, because the default admissible check is always applied
// first.
type Policy struct {
	// Admissible narrows which statements count. It runs after the default
	// check (verified as its own attesting party's), never instead of it.
	Admissible func(ref AttestationRef) bool

	// MaySupersede names the party entitled to supersede an attestation,
	// when it is not the superseded attestation's own `attesting`
	// (QUORUM §3.3's previous signer set, via the index's PartyVerifier).
	MaySupersede func(superseded, successor AttestationRef) bool
}

// PartyVerifier answers "is ref verified as party's statement?" when party is
// not a single identity — a quorum, whose k-of-n set is the one in effect for
// ref (QUORUM §3.3: a superseding quorum-publish is checked against the
// PREVIOUS publish's signers). handled is false for a party the verifier does
// not own, and the single-signer read recipe decides.
type PartyVerifier func(cs store.ContentStore, li store.LocationIndex, ref AttestationRef, party hash.Hash) (ok, handled bool)

// SetPartyVerifier installs v on the index, so every reader that walks this
// peer's attestation graph verifies a multi-party statement the same way.
// ext/quorum installs it at setup.
func (ix *Index) SetPartyVerifier(v PartyVerifier) {
	ix.mu.Lock()
	ix.party = v
	ix.mu.Unlock()
}

func (ix *Index) partyVerifier() PartyVerifier {
	if ix == nil {
		return nil
	}
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	return ix.party
}

// VerifiedAs reports whether ref is verified as party's statement: under a
// party verifier the index carries (a quorum), else by the single-signer read
// recipe at party's invariant pointer (VerifySpecificSigner).
func VerifiedAs(cs store.ContentStore, li store.LocationIndex, ix *Index, ref AttestationRef, party hash.Hash) bool {
	if v := ix.partyVerifier(); v != nil {
		if ok, handled := v(cs, li, ref, party); handled {
			return ok
		}
	}
	return VerifySpecificSigner(cs, li, ref.Hash, party)
}

// admissible is the default check — ref verified as its own attesting
// party's — then the consumer's narrowing.
func (p Policy) admissible(cs store.ContentStore, li store.LocationIndex, ix *Index, ref AttestationRef) bool {
	if !VerifiedAs(cs, li, ix, ref, ref.Data.Attesting) {
		return false
	}
	return p.Admissible == nil || p.Admissible(ref)
}

// supersedes reports whether successor counts as superseding superseded:
// admissible, and the statement of the party entitled to supersede it.
func (p Policy) supersedes(cs store.ContentStore, li store.LocationIndex, ix *Index, superseded, successor AttestationRef) bool {
	if !p.admissible(cs, li, ix, successor) {
		return false
	}
	if p.MaySupersede != nil {
		return p.MaySupersede(superseded, successor)
	}
	return VerifiedAs(cs, li, ix, successor, superseded.Data.Attesting)
}

// selfRevokes reports whether rev counts as att's self-revocation: admissible,
// and verified as att's attesting party's. `rev.attesting == att.attesting`
// is a field and decides nothing on its own.
func (p Policy) selfRevokes(cs store.ContentStore, li store.LocationIndex, ix *Index, att, rev AttestationRef) bool {
	return p.admissible(cs, li, ix, rev) && VerifiedAs(cs, li, ix, rev, att.Data.Attesting)
}
