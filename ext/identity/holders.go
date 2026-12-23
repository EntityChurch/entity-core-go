package identity

import (
	"context"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/attestation"
	"go.entitychurch.org/entity-core-go/ext/quorum"
)

// Repair set §7.12: a handoff moves the function. The holders of a function
// F under a quorum Q are the heads of its rotation roads: a root is a
// statement by Q conferring F (an identity-cert or an
// identity-rotation-recovery), a next step from S is a handoff whose
// target_cert is S (its attesting is S's attested, §4.3), and a statement
// counts when identity_verify_link passes for it and it is not ended. A
// statement is a link when it has a next step for which identity_verify_link
// passes, ended or not (§7.12 rule 1 amended, §7.14 item 1, §7.15 rule 2); a
// counted statement with no such step is a holder. Until §7.15 both read
// admissible and live, so a handoff its anchor revoked still counted: the new
// key held controller while every cert it signed failed step 3. So a
// recovery or retirement of a handoff ends the handoff's road and gives the
// function back to nobody: until cut H it made the cert the handoff rotated a
// holder again, which returned the function to the handed-off key — to the
// thief, when that key was the leak the recovery answers.
//
// Until cut G every reader asking "who holds F under Q now" looked up Q's
// own statements only, and a handoff's attesting is the old key: after a
// graceful roll the new key held no cap, was not the resolved controller and
// was not anchored, while the old key kept all three.

// holder is one head: the statement that makes its attested key hold the
// function now, and its road back to the root, head first.
type holder struct {
	ref  attestation.AttestationRef
	road []attestation.AttestationRef
}

// roads is one walk's result: its heads, and every counted statement on a
// road (heads and links).
type roads struct {
	heads   []holder
	counted map[hash.Hash]struct{}
}

// holds: some head's attested is key.
func (r roads) holds(key hash.Hash) bool {
	for _, h := range r.heads {
		if h.ref.Data.Attested == key {
			return true
		}
	}
	return false
}

// head is the holder whose statement is h.
func (r roads) head(h hash.Hash) (holder, bool) {
	for _, x := range r.heads {
		if x.ref.Hash == h {
			return x, true
		}
	}
	return holder{}, false
}

// onRoad: some road's statements, attested by key. A link's key still signs
// what it signed (§4.3), so a handle on any road is one Q certified.
func (r roads) onRoad(cs store.ContentStore, key hash.Hash) bool {
	for h := range r.counted {
		if a, err := loadAttestationRef(cs, h); err == nil && a.Data.Attested == key {
			return true
		}
	}
	return false
}

// holderRead is how one reader counts. asOf 0 is now. ended is false only
// for identity_anchor_for's certified check: identity_is_ended verifies a
// recovery, a recovery's verdict asks the anchor, and the anchor would then
// ask itself (the landed anchor reads admissible and live only).
// ctxOnly is the resolver's: its recursion bound is carried in ctx (DRAFT 11
// item 29), so every check it makes takes ctx — a root verified as Q's
// statement, and liveness under the default policy — and identity's
// topology check and admissible, which take none, are not run there.
type holderRead struct {
	ctx     context.Context
	asOf    uint64
	ended   bool
	ctxOnly bool
}

func nowRead() holderRead { return holderRead{ctx: context.Background(), ended: true} }

// functionHolders walks the rotation roads of function under quorumID.
// A road longer than max_depth (EXTENSION-ATTESTATION §9.1) yields no
// holder: a head past the bound is not known to be one.
func functionHolders(r holderRead, cs store.ContentStore, li store.LocationIndex, self crypto.PeerID, ix *attestation.Index, q *quorum.Handler, quorumID hash.Hash, function string) roads {
	out := roads{counted: map[hash.Hash]struct{}{}}
	if quorumID.IsZero() || ix == nil {
		return out
	}
	pol := identityPolicy(cs, li, q)
	if r.ctxOnly {
		pol = attestation.Policy{}
	}
	// verified is §7.15 rule 2: a statement is on a road only where
	// identity_verify_link passes for it, so a revocation that counts —
	// by its issuer or, under step 3, by the anchor — and step 4a remove
	// it, and the road reads as though it was never made. The certified
	// check (!r.ended) stays at admissible and live (rule 4): step 3 asks
	// that check, and would otherwise judge a revocation by its own
	// verdict. The resolver's read runs step 3 and step 4a under its ctx,
	// because identity_verify_link takes none and the resolution's bound
	// must span every verification it makes (DRAFT 11 item 29).
	v := newVerification()
	verified := func(ref attestation.AttestationRef) bool {
		switch {
		case !r.ended:
			return true
		case r.ctxOnly:
			return !revokedUnderRead(r, cs, li, self, ix, q, ref) && !confinementRefusesRead(r, cs, li, self, ix, ref.Hash, ref.Data)
		default:
			return v.link(cs, li, self, ix, q, ref) == nil
		}
	}
	// admitted is what makes a next step a link (§7.14 item 1, §7.15 rule
	// 2): identity's admissible, liveness under it, and verified. counts
	// adds "not ended".
	admitted := func(ref attestation.AttestationRef) bool {
		if identityStructure(ref.Data) != nil {
			return false
		}
		if ref.Data.Kind() != types.KindIdentityRotationHandoff {
			// A root is verified as Q's statement, under Q's set at as_of
			// (EXTENSION-QUORUM §5), with the reader's ctx.
			if !attestation.VerifiedAsAt(r.ctx, cs, li, ix, ref, quorumID, r.asOf) {
				return false
			}
			if !r.ctxOnly && identityTopologySignature(cs, li, q, ref.Hash, ref.Data) != nil {
				return false
			}
		} else if identityTopologySignature(cs, li, q, ref.Hash, ref.Data) != nil {
			// A handoff's dual signature: two keys, no set to resolve.
			return false
		}
		// Item 55's bindings: a recovery's old_handle is its target's
		// attested, a handoff's attesting is its target's attested.
		if _, rf := lifecycleBindings(cs, ref.Data); rf != nil {
			return false
		}
		return attestation.IsAttestationLiveCtx(r.ctx, cs, li, ix, ref.Hash, ref.Data, r.asOf, pol) && verified(ref)
	}
	ended := func(ref attestation.AttestationRef) bool {
		return r.ended && endedUnder(nil, cs, li, self, ix, q, ref.Hash, quorumID)
	}
	counts := func(ref attestation.AttestationRef) bool { return admitted(ref) && !ended(ref) }
	roots := attestation.FindAttestationsBy(cs, ix, quorumID, func(_ hash.Hash, a types.AttestationData) bool {
		k := a.Kind()
		return (k == types.KindIdentityCert || k == types.KindIdentityRotationRecovery) &&
			IdentityConfersFunction(cs, a, function)
	})
	var walk func(road []attestation.AttestationRef)
	walk = func(road []attestation.AttestationRef) {
		s := road[0]
		out.counted[s.Hash] = struct{}{}
		var next []attestation.AttestationRef
		link := false
		for _, n := range nextSteps(cs, ix, s) {
			if _, seen := out.counted[n.Hash]; seen || !admitted(n) {
				continue
			}
			link = true
			if !ended(n) {
				next = append(next, n)
			}
		}
		if len(next) == 0 {
			if !link {
				out.heads = append(out.heads, holder{ref: s, road: road})
			}
			return
		}
		if len(road) >= attestation.DefaultMaxChainDepth {
			return
		}
		for _, n := range next {
			walk(append([]attestation.AttestationRef{n}, road...))
		}
	}
	for _, root := range roots {
		if _, seen := out.counted[root.Hash]; !seen && counts(root) {
			walk([]attestation.AttestationRef{root})
		}
	}
	return out
}

// nextSteps are the handoffs of s: attesting is s's attested and
// target_cert is s, found through the attesting index (§7.12 rule 2's
// find_attestations_by, never _targeting).
func nextSteps(cs store.ContentStore, ix *attestation.Index, s attestation.AttestationRef) []attestation.AttestationRef {
	if s.Data.Attested.IsZero() {
		return nil
	}
	return attestation.FindAttestationsBy(cs, ix, s.Data.Attested, func(_ hash.Hash, a types.AttestationData) bool {
		if a.Kind() != types.KindIdentityRotationHandoff {
			return false
		}
		var p types.IdentityRotationHandoffProperties
		return types.DecodeProperties(a.Properties, &p) == nil && p.TargetCert == s.Hash
	})
}

// controllerHolders is the set every reader of §7.12 rule 2 reads for
// controller under quorumID, now.
func controllerHolders(cs store.ContentStore, li store.LocationIndex, self crypto.PeerID, ix *attestation.Index, q *quorum.Handler, quorumID hash.Hash) roads {
	return functionHolders(nowRead(), cs, li, self, ix, q, quorumID, types.FunctionController)
}

// descendantKeys is every key a handoff descending from s names, s's own
// attested first: the keys an ending of s ends as holders (§3.6
// identity_is_ended, repair set §7.11 rule 2 amended). A handoff counts here
// when identity's admissible holds for it; it is ended, so liveness is not
// asked.
func descendantKeys(cs store.ContentStore, li store.LocationIndex, ix *attestation.Index, q *quorum.Handler, s attestation.AttestationRef) []hash.Hash {
	keys := []hash.Hash{s.Data.Attested}
	seen := map[hash.Hash]struct{}{s.Hash: {}}
	frontier := []attestation.AttestationRef{s}
	for depth := 0; depth < attestation.DefaultMaxChainDepth && len(frontier) > 0; depth++ {
		var next []attestation.AttestationRef
		for _, f := range frontier {
			for _, n := range nextSteps(cs, ix, f) {
				if _, ok := seen[n.Hash]; ok || !identityAdmissible(cs, li, q, n) {
					continue
				}
				seen[n.Hash] = struct{}{}
				keys = append(keys, n.Data.Attested)
				next = append(next, n)
			}
		}
		frontier = next
	}
	return keys
}

// roadExpiry is §7.10 amended: the earliest expires_at on a holder's road,
// nil when no statement on it has one.
func roadExpiry(road []attestation.AttestationRef) *uint64 {
	var out *uint64
	for _, s := range road {
		if s.Data.ExpiresAt != nil && (out == nil || *s.Data.ExpiresAt < *out) {
			v := *s.Data.ExpiresAt
			out = &v
		}
	}
	return out
}
