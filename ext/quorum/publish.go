package quorum

import (
	"context"
	"time"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/attestation"
)

// Companion DRAFT 14 item 41: what judges a quorum-publish is the chain it
// is anchored in, never the set in effect when it was made. A set the chain
// has replaced can sign a publish claiming any moment and any chain
// position, and nothing a reader holds contradicts it, so only agreement
// with the reader's own verified walk anchors a publish.

// isPublishOf: e is a quorum-publish quorumID states.
func isPublishOf(quorumID hash.Hash, e types.AttestationData) bool {
	return e.Kind() == types.KindQuorumPublish && e.Attesting == quorumID
}

// publishVerifies is item 41's rule for p, a quorum-publish of quorumID. Let
// C be current_signer_set at the reader's asOf. p verifies when one of these
// holds, and in no other case:
//
//  1. anchored: p's signers, as a set, and its threshold equal C's, and K of
//     C sign p — a first publish and a superseding one alike;
//  2. continuing: p supersedes a publish of the quorum that verifies and that
//     the quorum has not revoked (item 33), and K of that predecessor's
//     signers and threshold, as written, sign p (§3.3's pinning).
//
// DRAFT 13 judged a superseding publish over its predecessor's snapshot
// whether or not the predecessor verified, so a retired set could forge a
// first publish naming itself and then a successor naming any set, and a
// reader new to the quorum accepted the successor.
//
// Walked back iteratively: p verifies iff some publish on its supersedes
// chain is anchored and every link above that one continues. Publishes are
// not in current_signer_set's walk (its kind filter), so computing C never
// reaches this rule, and C is taken once: the resolver state ctx carries
// reuses it. supersedes is a content hash, so the chain cannot cycle; seen
// guards a store that lies.
func (h *Handler) publishVerifies(ctx context.Context, cs store.ContentStore, li store.LocationIndex, p attestation.AttestationRef, quorumID hash.Hash, asOf uint64) bool {
	if !isPublishOf(quorumID, p.Data) {
		return false
	}
	ctx = ensureResolverState(ctx)
	cur, curK, cerr := h.CurrentSignerSetCtx(ctx, quorumID, asOf)
	anchored := func(p attestation.AttestationRef) bool {
		if cerr != nil {
			// A fork or an unavailable resolver determines no set, so
			// nothing agrees with it.
			return false
		}
		signers, k, ok := installedSet(p.Data)
		if !ok || k != curK || !signerSetsEqual(signers, cur) {
			return false
		}
		_, ok = VerifyKOfNSignatures(cs, li, p.Hash, cur, curK)
		return ok
	}
	seen := make(map[hash.Hash]struct{})
	for {
		if _, dup := seen[p.Hash]; dup {
			return false
		}
		seen[p.Hash] = struct{}{}
		if anchored(p) {
			return true
		}
		pred, ok := publishPredecessor(cs, quorumID, p)
		if !ok || !publishContinues(cs, li, p, pred) || h.publishRevoked(ctx, cs, li, quorumID, pred, asOf) {
			return false
		}
		p = pred
	}
}

// publishPredecessor is the publish p supersedes, when it is one of the
// quorum's publishes.
func publishPredecessor(cs store.ContentStore, quorumID hash.Hash, p attestation.AttestationRef) (attestation.AttestationRef, bool) {
	if p.Data.Supersedes == nil {
		return attestation.AttestationRef{}, false
	}
	pred, err := loadAttestationFromStore(cs, *p.Data.Supersedes)
	if err != nil || !isPublishOf(quorumID, pred) {
		return attestation.AttestationRef{}, false
	}
	return attestation.AttestationRef{Hash: *p.Data.Supersedes, Data: pred}, true
}

// publishContinues: K of pred's signers and threshold, as written, sign p.
// The link alone — whether pred verifies is the caller's question.
func publishContinues(cs store.ContentStore, li store.LocationIndex, p, pred attestation.AttestationRef) bool {
	signers, k, ok := installedSet(pred.Data)
	if !ok {
		return false
	}
	_, ok = VerifyKOfNSignatures(cs, li, p.Hash, signers, k)
	return ok
}

// publishRevoked: a revocation of pred counts as the quorum's — verified
// over the keys pred names (item 29) — and is in effect at asOf. Once
// verified it is final (item 33).
func (h *Handler) publishRevoked(ctx context.Context, cs store.ContentStore, li store.LocationIndex, quorumID hash.Hash, pred attestation.AttestationRef, asOf uint64) bool {
	ix := h.attIndex()
	if ix == nil {
		return false
	}
	now := asOf
	if now == 0 {
		now = uint64(time.Now().UnixMilli())
	}
	for _, rh := range attestation.FindRevocationsFor(ix, pred.Hash) {
		rev, err := loadAttestationFromStore(cs, rh)
		if err != nil || rev.Attesting != quorumID {
			continue
		}
		if h.verifiedAs(ctx, cs, li, attestation.AttestationRef{Hash: rh, Data: rev}, quorumID, asOf) && timeEffective(rev, now) {
			return true
		}
	}
	return false
}

// PublishChainForkedError: more than one verifying publish of the quorum is
// superseded by no verifying publish. Two heads determine nothing, whatever
// they name, first publishes included (item 41; item 31 rules the same for
// updates).
type PublishChainForkedError struct {
	QuorumID hash.Hash
	Heads    []hash.Hash
}

func (e *PublishChainForkedError) Error() string {
	return "quorum_publish_chain_forked: quorum_id=" + e.QuorumID.String()
}

// PublishHead is the head of quorumID's publish chain at asOf (item 41): the
// verifying publish, unrevoked (companion DRAFT 15 item 50), that no
// verifying publish supersedes. A publish superseded by a revoked one stays
// superseded, so P1 <- P2 with P2 revoked has no head. (nil, nil) when no
// publish verifies; *PublishChainForkedError when more than one is a head.
// A reader that relies on the publish chain, a seeding contact included
// (item 46), uses the head.
func (h *Handler) PublishHead(ctx context.Context, quorumID hash.Hash, asOf uint64) (*attestation.AttestationRef, error) {
	h.mu.RLock()
	cs, li, att := h.cs, h.li, h.att
	h.mu.RUnlock()
	if cs == nil || li == nil || att == nil {
		return nil, errString("quorum handler not wired (SetupStore pending)")
	}
	ix := att.Index()
	ctx = ensureResolverState(ctx)
	verified := make(map[hash.Hash]attestation.AttestationRef)
	for _, p := range attestation.FindAttestationsTargeting(cs, ix, quorumID, func(_ hash.Hash, a types.AttestationData) bool {
		return isPublishOf(quorumID, a)
	}) {
		if h.publishVerifies(ctx, cs, li, p, quorumID, asOf) {
			verified[p.Hash] = p
		}
	}
	var heads []attestation.AttestationRef
	for _, p := range verified {
		// Item 50: a revoked publish still verifies, and it still
		// supersedes its predecessor, but it is not a head. A later publish
		// continuing that predecessor is then the only head, not a fork.
		if h.publishRevoked(ctx, cs, li, quorumID, p, asOf) {
			continue
		}
		superseded := false
		for _, s := range ix.FindBySupersedes(p.Hash) {
			if _, ok := verified[s]; ok {
				superseded = true
				break
			}
		}
		if !superseded {
			heads = append(heads, p)
		}
	}
	switch len(heads) {
	case 0:
		return nil, nil
	case 1:
		return &heads[0], nil
	}
	fork := &PublishChainForkedError{QuorumID: quorumID}
	for _, hd := range heads {
		fork.Heads = append(fork.Heads, hd.Hash)
	}
	return nil, fork
}

// PublishRevoked: the quorum has revoked the publish p (item 33, final), so
// a contacts entry naming it is dead (companion DRAFT 15 item 50). False for
// anything that is not one of quorumID's publishes.
func (h *Handler) PublishRevoked(quorumID, p hash.Hash) bool {
	h.mu.RLock()
	cs, li := h.cs, h.li
	h.mu.RUnlock()
	if cs == nil || li == nil {
		return false
	}
	data, err := loadAttestationFromStore(cs, p)
	if err != nil || !isPublishOf(quorumID, data) {
		return false
	}
	return h.publishRevoked(ensureResolverState(context.Background()), cs, li, quorumID, attestation.AttestationRef{Hash: p, Data: data}, 0)
}

// PublishLinksBack reports whether p's supersedes chain runs back to the
// publish `to`, every link verifying K-of-N over its predecessor's signers
// and threshold as written (§3.3's continuity). This is how a cached anchor
// moves (item 46): along its own chain, and never by agreement with a
// contact's current set.
func (h *Handler) PublishLinksBack(quorumID hash.Hash, p attestation.AttestationRef, to hash.Hash) bool {
	h.mu.RLock()
	cs, li := h.cs, h.li
	h.mu.RUnlock()
	if cs == nil || li == nil {
		return false
	}
	seen := make(map[hash.Hash]struct{})
	for {
		if p.Hash == to {
			return true
		}
		if _, dup := seen[p.Hash]; dup {
			return false
		}
		seen[p.Hash] = struct{}{}
		pred, ok := publishPredecessor(cs, quorumID, p)
		if !ok || !publishContinues(cs, li, p, pred) {
			return false
		}
		p = pred
	}
}

// publishEntitled is what a keeper keeps for a quorum-publish (item 41,
// "who reads it"): for a superseding publish, the signatures of its
// predecessor's signers as written, and for any publish that names C, C's
// as well. A publish that names neither counts for nobody.
//
// And its published_handle's (companion DRAFT 15 item 54): only a publish
// the handle has signed seeds an empty contacts entry, so the publishing
// side carries that signature and a seeding contact keeps it (item 22).
func (h *Handler) publishEntitled(ctx context.Context, cs store.ContentStore, li store.LocationIndex, att types.AttestationData) []hash.Hash {
	var out []hash.Hash
	var props types.QuorumPublishProperties
	if err := types.DecodeProperties(att.Properties, &props); err == nil && props.PublishedHandle != nil && !props.PublishedHandle.IsZero() {
		out = append(out, *props.PublishedHandle)
	}
	if att.Supersedes != nil {
		if signers, _, src, err := h.ownEventSet(ctx, cs, li, att.Attesting, att); err == nil && src == publishedKeys {
			out = append(out, signers...)
		}
	}
	if cur, k, err := h.CurrentSignerSetCtx(ctx, att.Attesting, 0); err == nil {
		if signers, pk, ok := installedSet(att); ok && pk == k && signerSetsEqual(signers, cur) {
			out = append(out, cur...)
		}
	}
	return dedupHashes(out)
}

func dedupHashes(xs []hash.Hash) []hash.Hash {
	seen := make(map[hash.Hash]struct{}, len(xs))
	out := xs[:0:0]
	for _, x := range xs {
		if _, ok := seen[x]; ok {
			continue
		}
		seen[x] = struct{}{}
		out = append(out, x)
	}
	return out
}
