package quorum

import (
	"context"
	"encoding/hex"
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/attestation"
)

// IsQuorumID returns true iff `h` refers to a system/quorum entity bound at
// its canonical path system/quorum/{hex(h)} on the local peer's tree per
// §4.3. Path-based lookup is normative — the quorum is "known" only if it
// is bound at its canonical path on the local tree (TV-Q6, TV-Q8 type
// mismatch fails closed).
//
// Race semantics during bootstrap / sync catch-up: this function is
// stateless and re-evaluates at each call. If a cert validation runs before
// the relevant quorum entity has been written, the call returns false and
// dispatch falls through accordingly; subsequent calls after the quorum is
// written return true.
func IsQuorumID(cs store.ContentStore, li store.LocationIndex, h hash.Hash) bool {
	if h.IsZero() {
		return false
	}
	path := QuorumPath(h)
	entHash, ok := li.Get(path)
	if !ok {
		return false
	}
	ent, ok := cs.Get(entHash)
	if !ok {
		return false
	}
	return ent.Type == types.TypeQuorum
}

// QuorumPath returns the canonical storage path for a quorum entity per
// §7: system/quorum/{quorum_id_hex} (lowercase hex of the full 33-byte
// system/hash byte sequence).
func QuorumPath(quorumID hash.Hash) string {
	return "system/quorum/" + hex.EncodeToString(quorumID.Bytes())
}

// QuorumEventPath returns the canonical storage path for a quorum-update
// or quorum-publish attestation under quorumID per §7:
// system/quorum/{quorum_id_hex}/event/{hash_hex}.
func QuorumEventPath(quorumID, eventHash hash.Hash) string {
	return QuorumPath(quorumID) + "/event/" + hex.EncodeToString(eventHash.Bytes())
}

// CurrentSignerSet is §4.2's current_signer_set now: the set the quorum
// entity and its verified quorum-update chain put in effect, resolved by the
// quorum's mode (§5.1, §5.2). Use CurrentSignerSetAt for a historical
// timestamp, and CurrentSignerSetCtx when a parent context carries a
// resolution's bound.
//
// Nothing is cached (§4.2.1 as companion DRAFT 11 item 30 restates it: a
// cached entry MUST be what a fresh walk returns at that call). Every input
// to the walk can change the answer with no write the quorum sees: a
// signature kept after the update, an update's not_before or expires_at
// passing, an identity-resolved member's controller. A fresh walk is the
// answer by definition, and a chain is short.
func (h *Handler) CurrentSignerSet(quorumID hash.Hash) ([]hash.Hash, uint64, error) {
	return h.CurrentSignerSetCtx(context.Background(), quorumID, 0)
}

// CurrentSignerSetAt returns the signer set + threshold that was live at
// the given epoch-millisecond timestamp per §4.2 / §5.2 (`as_of`). When asOf
// is 0 the result equals CurrentSignerSet. The resolver honors asOf: in an
// identity-resolved group, a member resolves to the controller live then.
func (h *Handler) CurrentSignerSetAt(quorumID hash.Hash, asOf uint64) ([]hash.Hash, uint64, error) {
	return h.CurrentSignerSetCtx(context.Background(), quorumID, asOf)
}

// CurrentSignerSetCtx is the full-control entry point. It carries the
// resolution bound (§5.2's depth and the resolutions in progress) in ctx, so
// a nested call — from a resolver, or from a verification a resolver's
// liveness check makes — sees the same bound (companion DRAFT 11 item 29:
// the bound spans every hop within one top-level call).
//
// A resolution of quorumID met again while it is in progress is a cycle
// (identity_resolver_cycle) and one past MaxResolverDepth is
// identity_resolver_max_depth_exceeded. Either is the caller's member slot
// failing, never the set's answer: the slot contributes no signer
// (resolveSigners). A finished resolution is reused within the call — a set
// reached twice is not a cycle — unless meeting a resolution in progress
// shaped it, because then a later reach from outside that resolution would
// answer differently.
func (h *Handler) CurrentSignerSetCtx(ctx context.Context, quorumID hash.Hash, asOf uint64) ([]hash.Hash, uint64, error) {
	st, hasParent := getResolverState(ctx)
	if !hasParent {
		ctx, st = withResolverState(ctx)
	}
	key := resolutionKey{quorumID: quorumID, asOf: asOf}
	if done, ok := st.done[key]; ok {
		return append([]hash.Hash(nil), done.signers...), done.threshold, done.err
	}
	if _, inProgress := st.inProgress[key]; inProgress {
		st.taintInProgress()
		return nil, 0, &ResolverCycleError{QuorumID: quorumID}
	}
	// st.depth counts the resolutions open around this one: the top-level
	// call plus MaxResolverDepth nested beneath it, as before.
	if st.depth > MaxResolverDepth {
		st.taintInProgress()
		return nil, 0, &ResolverDepthExceededError{QuorumID: quorumID, Depth: st.depth}
	}
	st.inProgress[key] = struct{}{}
	st.depth++
	defer func() {
		delete(st.inProgress, key)
		delete(st.tainted, key)
		st.depth--
	}()

	signers, threshold, mode, err := h.unresolvedSignerSet(ctx, quorumID, asOf)
	if err == nil {
		signers, err = h.resolveSigners(ctx, quorumID, mode, signers, asOf)
	}
	if err != nil {
		signers, threshold = nil, 0
	}
	if _, tainted := st.tainted[key]; !tainted {
		st.done[key] = resolution{signers: append([]hash.Hash(nil), signers...), threshold: threshold, err: err}
	}
	return signers, threshold, err
}

// QuorumChainForkedError is current_signer_set's quorum_chain_forked
// (companion DRAFT 11 item 31): more than one verified update is a live
// successor of ForkPoint (the quorum_id itself for two first updates), and
// the chain determines no set.
type QuorumChainForkedError struct {
	QuorumID  hash.Hash
	ForkPoint hash.Hash
}

func (e *QuorumChainForkedError) Error() string {
	return "quorum_chain_forked: quorum_id=" + e.QuorumID.String() + " fork_point=" + e.ForkPoint.String()
}

// unresolvedSignerSet is the (signers, threshold) the quorum entity and its
// verified quorum-update chain give at asOf, before §5's resolver runs, and
// the quorum's resolution mode. asOf == 0 means "current".
//
// The walk (QUORUM §4.2 as companion DRAFT 11 items 29–31 restate it) goes
// forward from the quorum entity. An update is a link only if it is
// verified K-of-N over the set its predecessor puts in effect, and its
// predecessor is itself a link (or the quorum entity): presence in the tree
// or the index validates nothing (core §3.5). A walk that started anywhere
// in the index judged an update over a predecessor nobody had verified, so
// an unsigned update naming any key, followed by one that key signed, handed
// it the quorum. Forward from the entity, the unsigned first update is not a
// link and nothing above it is reached.
func (h *Handler) unresolvedSignerSet(ctx context.Context, quorumID hash.Hash, asOf uint64) ([]hash.Hash, uint64, string, error) {
	h.mu.RLock()
	cs := h.cs
	li := h.li
	att := h.att
	h.mu.RUnlock()
	if cs == nil || li == nil || att == nil {
		return nil, 0, "", fmt.Errorf("quorum handler not wired (SetupStore pending)")
	}
	li = selectionIndex(ctx, li)
	q, err := loadQuorum(cs, li, quorumID)
	if err != nil {
		return nil, 0, "", err
	}
	mode := q.SignerResolution
	if mode == "" {
		mode = types.SignerResolutionConcrete
	}
	w := chainWalk{h: h, ctx: ctx, cs: cs, li: li, ix: att.Index(), quorumID: quorumID, asOf: asOf,
		visited: make(map[hash.Hash]struct{})}
	head, err := w.headFrom(nil)
	if err != nil {
		return nil, 0, "", err
	}
	if head == nil {
		return q.Signers, q.Threshold, mode, nil
	}
	signers, threshold, ok := installedSet(head.Data)
	if !ok {
		return q.Signers, q.Threshold, mode, nil
	}
	return signers, threshold, mode, nil
}

// chainWalk is one forward walk of a quorum's update chain.
type chainWalk struct {
	h        *Handler
	ctx      context.Context
	cs       store.ContentStore
	li       store.LocationIndex
	ix       *attestation.Index
	quorumID hash.Hash
	asOf     uint64
	visited  map[hash.Hash]struct{}
}

func (w chainWalk) now() uint64 {
	if w.asOf != 0 {
		return w.asOf
	}
	return uint64(time.Now().UnixMilli())
}

// headFrom returns the head of the live chain above pred (nil = the quorum
// entity): the head of the one successor branch that has one, else pred
// itself when it is in effect, else nothing. A revoked or expired update
// with a live branch above it is passed through, and one with none is not
// the head, so predecessor revival (ATTESTATION §4.3) restores the set before
// it. Two successor branches with a head each is a fork (item 31): neither
// is chosen, because the tie-break fields are the signer's to pick.
func (w chainWalk) headFrom(pred *attestation.AttestationRef) (*attestation.AttestationRef, error) {
	var heads []*attestation.AttestationRef
	for _, s := range w.links(pred) {
		hd, err := w.headFrom(&s)
		if err != nil {
			return nil, err
		}
		if hd != nil {
			heads = append(heads, hd)
		}
	}
	if len(heads) > 1 {
		fork := w.quorumID
		if pred != nil {
			fork = pred.Hash
		}
		return nil, &QuorumChainForkedError{QuorumID: w.quorumID, ForkPoint: fork}
	}
	if len(heads) == 1 {
		return heads[0], nil
	}
	if pred != nil && w.inEffect(*pred) {
		return pred, nil
	}
	return nil, nil
}

// links are the updates that are links above pred: a quorum-update of this
// quorum superseding pred (a first update when pred is nil), stated by the
// quorum — entitlement before any verifier runs (item 29) — and verified as
// the quorum's over the set pred puts in effect (items 29, 30).
func (w chainWalk) links(pred *attestation.AttestationRef) []attestation.AttestationRef {
	var cands []hash.Hash
	if pred == nil {
		for _, u := range attestation.FindAttestationsTargeting(w.cs, w.ix, w.quorumID, func(_ hash.Hash, a types.AttestationData) bool {
			return a.Supersedes == nil
		}) {
			cands = append(cands, u.Hash)
		}
	} else {
		cands = w.ix.FindBySupersedes(pred.Hash)
	}
	var out []attestation.AttestationRef
	for _, c := range cands {
		if _, seen := w.visited[c]; seen {
			continue
		}
		a, err := loadAttestationFromStore(w.cs, c)
		if err != nil || a.Kind() != types.KindQuorumUpdate ||
			a.Attesting != w.quorumID || a.Attested != w.quorumID {
			continue
		}
		w.visited[c] = struct{}{}
		ref := attestation.AttestationRef{Hash: c, Data: a}
		if !w.h.verifiedAs(w.ctx, w.cs, w.li, ref, w.quorumID, w.asOf) {
			continue
		}
		out = append(out, ref)
	}
	return out
}

// inEffect: u's time bounds hold at the walk's time and no revocation of it
// counts as the quorum's. A revocation is judged over the set u installed
// (item 29), never the set u replaced, and once verified it is final
// (item 33): its own time bounds decide it.
func (w chainWalk) inEffect(u attestation.AttestationRef) bool {
	now := w.now()
	if !timeEffective(u.Data, now) {
		return false
	}
	for _, rh := range attestation.FindRevocationsFor(w.ix, u.Hash) {
		rev, err := loadAttestationFromStore(w.cs, rh)
		if err != nil || rev.Attesting != w.quorumID {
			continue
		}
		ref := attestation.AttestationRef{Hash: rh, Data: rev}
		if !w.h.verifiedAs(w.ctx, w.cs, w.li, ref, w.quorumID, w.asOf) {
			continue
		}
		// companion DRAFT 12 item 33: the revocation is final, so it counts
		// by its own not_before and expires_at alone. No statement about it
		// is asked for.
		if timeEffective(rev, now) {
			return false
		}
	}
	return true
}

func timeEffective(a types.AttestationData, now uint64) bool {
	if a.NotBefore != nil && now < *a.NotBefore {
		return false
	}
	if a.ExpiresAt != nil && now >= *a.ExpiresAt {
		return false
	}
	return true
}

// installedSet is the set an own event puts in effect, read from its fields
// (item 29): a quorum-update's new_signers and new_threshold, a
// quorum-publish's signers and threshold.
func installedSet(e types.AttestationData) ([]hash.Hash, uint64, bool) {
	switch e.Kind() {
	case types.KindQuorumUpdate:
		var p types.QuorumUpdateProperties
		if err := types.DecodeProperties(e.Properties, &p); err == nil && len(p.NewSigners) > 0 && p.NewThreshold > 0 {
			return p.NewSigners, p.NewThreshold, true
		}
	case types.KindQuorumPublish:
		var p types.QuorumPublishProperties
		if err := types.DecodeProperties(e.Properties, &p); err == nil && len(p.Signers) > 0 && p.Threshold > 0 {
			return p.Signers, p.Threshold, true
		}
	}
	return nil, 0, false
}

func loadQuorum(cs store.ContentStore, li store.LocationIndex, quorumID hash.Hash) (types.QuorumData, error) {
	entHash, ok := li.Get(QuorumPath(quorumID))
	if !ok {
		return types.QuorumData{}, fmt.Errorf("quorum_not_found: %s", quorumID)
	}
	ent, ok := cs.Get(entHash)
	if !ok || ent.Type != types.TypeQuorum {
		return types.QuorumData{}, fmt.Errorf("quorum_not_found: %s", quorumID)
	}
	q, err := types.QuorumDataFromEntity(ent)
	if err != nil {
		return types.QuorumData{}, fmt.Errorf("decode quorum: %w", err)
	}
	return q, nil
}

// resolveSigners is §5's resolution of an unresolved set, run at every call.
// A member slot whose resolution fails — it meets a resolution in progress,
// exceeds MaxResolverDepth, or resolves to nothing — contributes no signer,
// and the rest of the set resolves (companion DRAFT 11 item 29, replacing
// §5.2's error at the set). A member can always withhold its signature, so
// a void slot gives it nothing it lacks; an error at the set gave one member
// a veto over the quorum, including over the update that would remove it.
// A mode with no resolver registered is still the set's error (§5.3.1).
func (h *Handler) resolveSigners(ctx context.Context, quorumID hash.Hash, mode string, signers []hash.Hash, asOf uint64) ([]hash.Hash, error) {
	if mode == types.SignerResolutionConcrete {
		return signers, nil
	}
	h.mu.RLock()
	cs, li := h.cs, h.li
	h.mu.RUnlock()
	li = selectionIndex(ctx, li)
	resolver, ok := h.resolvers.lookup(mode)
	if !ok {
		return nil, &ResolverError{
			QuorumID:       quorumID,
			ModeName:       mode,
			AvailableModes: h.resolvers.availableModes(),
		}
	}
	resolved := make([]hash.Hash, 0, len(signers))
	for _, s := range signers {
		r, err := resolver(ctx, s, cs, li, asOf)
		if err != nil || r.IsZero() {
			continue
		}
		resolved = append(resolved, r)
	}
	return resolved, nil
}

// hashLess provides deterministic ordering (lowest content_hash).
// Identical to ext/attestation's hashLess; replicated here to avoid
// exporting a helper from the substrate package.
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
