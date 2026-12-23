package identity

import (
	"fmt"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/attestation"
	"go.entitychurch.org/entity-core-go/ext/quorum"
)

// applyCapEffects is §6.3 phase 2's local capability effects, for one
// accepted statement, on every road that runs phase 2: an invoked
// process_attestation, a local create (repair set §7.13 item 1) and an
// arrival (sync, or any binding another peer causes). They are the effects
// no identity verdict reads, so the arrival pass runs them once per write,
// after its fixed point, for the statements still accepted there — never on
// a statement's first acceptance (repair set §7.2's "or any side effect";
// rust's apply_cap_effects after its arrival loop, py's _EFFECTS_CAPS pass).
// Until G-A2 (arch's G-R38-2) the arrival road ran neither: a retirement that
// arrived by sync left the retired controller's local peer→controller cap
// authorizing, since dispatch re-checks no liveness.
//
//	(identity-retirement, *)          → revoke_local_caps_for_attested
//	(identity-rotation-recovery, *)   → revoke_local_caps_for_attested
//	                                    (the superseded key, §7.11 rule 2)
//	(identity-rotation-handoff, *)    → revoke_local_caps_for_attested
//	                                    (the rotated-out key, §7.12 rule 3)
//	(revocation, *)                   → revoke_local_caps_for_attested
//	                                    (every key it ends, §7.14 item 3)
//	(controller-conferring statement) → maybe_issue_local_controller_cap
//
// Every revoke reaches the keys of the handoffs descending from what it
// ends, and spares a key that still holds controller by another holder
// statement (§7.11 rule 2 amended). Returns the failures for phase 3.
func (h *Handler) applyCapEffects(hctx *handler.HandlerContext, attHash hash.Hash, a types.AttestationData) []sideEffectFailure {
	switch a.Kind() {
	case types.KindIdentityCert:
		if f := h.maybeIssueLocalControllerCap(hctx, attHash, a); f != nil {
			return []sideEffectFailure{*f}
		}
	case types.KindIdentityRotationRecovery, types.KindIdentityRotationHandoff:
		// A recovery ends the superseded key and confers its function on
		// the new one (repair set §7.11 rule 2); a handoff moves the
		// function from its attesting key to its attested (§7.12 rule 3).
		// Both effects run, and neither's failure stops the other (PI-5).
		var fails []sideEffectFailure
		if f := h.revokeLocalCapsForRotated(hctx, attHash, a); f != nil {
			fails = append(fails, *f)
		}
		if f := h.maybeIssueLocalControllerCap(hctx, attHash, a); f != nil {
			fails = append(fails, *f)
		}
		return fails
	case types.KindIdentityRetirement:
		if f := h.revokeLocalCapsForAttested(hctx, a); f != nil {
			return []sideEffectFailure{*f}
		}
	case types.KindRevocation:
		if f := h.endRevokedRoads(hctx); f != nil {
			return []sideEffectFailure{*f}
		}
	}
	return nil
}

// endRevokedRoads is repair set §7.14 item 3's (revocation, *) arm. The
// obligation is on the outcome: a controller cap stops being presentable no
// later than the fixed point of the write at which a revocation of its road
// first counts — usually the revocation's own arrival, but it can be a later
// write, such as the quorum event that lets it verify. So it is read from the
// caps, not from one arriving revocation: every cap this peer granted and has
// not marked, whose grantee's road under this peer's anchor carries a
// revocation that counts, is marked — unless the grantee still holds
// controller there (endHolders). A revocation that does not count marks
// nothing: it stays bound and counts toward nothing (§6.3 phase 2a), and a
// marker is never undone. Until cut H only revoke_attestation cascaded, so
// Q's revocation of the anchor's controller cert, created at another of Q's
// agents and synced here, ended the cert and left its cap presentable.
func (h *Handler) endRevokedRoads(hctx *handler.HandlerContext) *sideEffectFailure {
	h.mu.RLock()
	att, q := h.att, h.q
	h.mu.RUnlock()
	anchor, ok := agentAnchor(hctx.Store, hctx.LocationIndex, hctx.LocalPeerID)
	if !ok || att == nil || q == nil {
		return nil
	}
	ix := att.Index()
	grantees := map[hash.Hash]struct{}{}
	for _, g := range listGrantedCaps(store.DurableContent(hctx.Store), store.DurableIndex(hctx.LocationIndex)) {
		grantees[g.data.Grantee] = struct{}{}
	}
	var keys []hash.Hash
	for k := range grantees {
		if roadRevoked(hctx.Store, hctx.LocationIndex, hctx.LocalPeerID, ix, q, anchor, k) {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil
	}
	return h.endHolders(hctx, keys, "process_attestation-revocation-revoke-cap")
}

// roadRevoked: some statement conferring controller on key, on a road that
// starts at anchor, has a revocation that counts against it or against a
// statement it rotates. A revocation of a root ends every road from it; a
// revocation of a handoff ends that handoff's road on, and its target is the
// head again (§7.12, amended: a revoked handoff is not live).
func roadRevoked(cs store.ContentStore, li store.LocationIndex, self crypto.PeerID, ix *attestation.Index, q *quorum.Handler, anchor, key hash.Hash) bool {
	naming := attestation.FindAttestationsTargeting(cs, ix, key, func(_ hash.Hash, a types.AttestationData) bool {
		return IdentityConfersFunction(cs, a, types.FunctionController)
	})
	for _, s := range naming {
		revoked, cur := false, s
		for depth := 0; depth < attestation.DefaultMaxChainDepth; depth++ {
			revoked = revoked || revokedByCounting(cs, li, self, ix, q, cur)
			if cur.Data.Kind() != types.KindIdentityRotationHandoff {
				// A root: a cert or a recovery, Q's own statement.
				if revoked && cur.Data.Attesting == anchor {
					return true
				}
				break
			}
			t, r := lifecycleTarget(cs, cur.Data)
			if r != nil || t.Hash.IsZero() {
				break
			}
			cur = t
		}
	}
	return false
}

// revokedByCounting is §3.6 step 3's "a revocation counts" for ref, with the
// statement's own issuer among its revokers (liveness's self-revocation): a
// revocation of ref verified as its revoker's statement, live under
// identity's admissible, by ref's issuer or an authorized revoker.
func revokedByCounting(cs store.ContentStore, li store.LocationIndex, self crypto.PeerID, ix *attestation.Index, q *quorum.Handler, ref attestation.AttestationRef) bool {
	pol := identityPolicy(cs, li, q)
	for _, rh := range attestation.FindRevocationsFor(ix, ref.Hash) {
		rev, err := loadAttestationRef(cs, rh)
		if err != nil || !attestation.VerifiedAs(cs, li, ix, rev, rev.Data.Attesting) ||
			!attestation.IsAttestationLiveWith(cs, li, ix, rev.Hash, rev.Data, 0, pol) {
			continue
		}
		if rev.Data.Attesting == ref.Data.Attesting ||
			IdentityIsAuthorizedRevoker(cs, li, self, ix, q, rev.Data.Attesting, ref.Hash, ref.Data) {
			return true
		}
	}
	return false
}

// runRevocationSweep is endRevokedRoads at an arrival's fixed point, whatever
// the write bound: a quorum event or a later statement can be the write at
// which a revocation already bound here first counts.
func (h *Handler) runRevocationSweep() {
	h.mu.RLock()
	cs, li, peerID := h.cs, h.li, h.peerID
	h.mu.RUnlock()
	if cs == nil || li == nil {
		return
	}
	hctx := handler.OwnCodeContext(cs, li, peerID, h.identityHash(), handlerPattern) // core -C Am. 8 §14: the handler's grant, never the peer's own act
	if f := h.endRevokedRoads(hctx); f != nil {
		_, _, _ = emitControllerEvent(hctx, f.subkind, f.handlerID, hash.Hash{}, types.KindRevocation, f.errCode, f.errDetail)
	}
}

// maybeIssueLocalControllerCap mints this peer's peer→controller cap for the
// key a statement makes a controller, exactly where configure's phase 4
// would: the statement is a holder of controller under this peer's
// trusts_quorum (repair set §7.11 rule 1 amended, §7.12) — a top-level
// controller cert, a recovery of one, or a handoff descending from either,
// verified, not ended, live, and with no counted handoff of its own — and the
// cap carries peer-config's controller_grants. Its expires_at is the record's
// bound and its holder's road's (§7.10). Another quorum's controller is
// minted nothing (item 55 on the grant side): its road does not start at
// trusts_quorum. A re-sync rebinds the unmarked cap already indexed under the
// record's link with the same terms; a key whose cap was marked is minted a
// new one at the current time (repair set §7.9 rule 4).
func (h *Handler) maybeIssueLocalControllerCap(hctx *handler.HandlerContext, attHash hash.Hash, a types.AttestationData) *sideEffectFailure {
	h.mu.RLock()
	kp, self, ready, att, q := h.keypair, h.identity, h.ready, h.att, h.q
	h.mu.RUnlock()
	if !ready || att == nil || q == nil {
		return nil
	}
	pc, ok := loadPeerConfig(hctx.Store, hctx.LocationIndex, hctx.LocalPeerID)
	if !ok || pc.TrustsQuorum.IsZero() {
		return nil
	}
	// IDENTITY repair set §7.6 rule 3: a record minted under a caller's
	// capability whose link is expired or revoked mints nothing. Before cut B
	// this road re-minted from the persisted controller_grants as the peer's
	// own act, so a caller-requested configure outlived a revoked caller
	// (py SA-PY-119, B-7).
	if !peerConfigLive(pc, store.DurableContent(hctx.Store), store.DurableIndex(hctx.LocationIndex)) {
		return nil
	}
	if !IdentityConfersFunction(hctx.Store, a, types.FunctionController) {
		return nil
	}
	live := enumerateLiveControllerCerts(hctx.Store, hctx.LocationIndex, hctx.LocalPeerID, att.Index(), q, pc.TrustsQuorum)
	c, ok := live.head(attHash)
	if !ok {
		return nil
	}
	w := &hctxWriter{hctx: hctx, local: self.ContentHash}
	// Indexed under the record's link (repair set §7.9 rule 1); the link's
	// chain is durable under peer_config's retention, and the entry keeps it
	// past the record.
	keep := func(effect string) error {
		link, ok := store.DurableContent(hctx.Store).Get(*pc.MintedUnder)
		if !ok {
			return errString("the record's link does not resolve")
		}
		return hctx.KeepCapability(link, effect)
	}
	mint := func(cap types.CapabilityTokenData) (hash.Hash, error) {
		return issueLocalPeerToControllerCap(w, kp, self, cap)
	}
	expiresAt := controllerCapExpiry(pc.ExpiresAt, live, c.ref.Data.Attested)
	if _, err := grantController(w, hctx.Store, hctx.LocationIndex, self, c.ref.Data.Attested, pc.ControllerGrants, expiresAt, pc.MintedUnder, keep, mint); err != nil {
		return &sideEffectFailure{
			subkind:   types.EventSubkindFailureObservation,
			handlerID: HandlerIDIssueLocalControllerCap,
			errCode:   "cap_issue_failed", errDetail: err.Error(),
		}
	}
	return nil
}

// endHolders is repair set §7.11 rule 2 amended: an ending under this peer's
// anchor marks every cap this peer granted to keys, by grantee through the
// index, except a key that still holds controller by another holder
// statement there (its cap stands: one cap per key, phase 4's
// de-duplication). keys is what the ending ends: the ended statement's key
// and those of the handoffs descending from it.
func (h *Handler) endHolders(hctx *handler.HandlerContext, keys []hash.Hash, reason string) *sideEffectFailure {
	h.mu.RLock()
	att, q := h.att, h.q
	h.mu.RUnlock()
	anchor, ok := agentAnchor(hctx.Store, hctx.LocationIndex, hctx.LocalPeerID)
	if !ok || att == nil || q == nil {
		return nil
	}
	live := enumerateLiveControllerCerts(hctx.Store, hctx.LocationIndex, hctx.LocalPeerID, att.Index(), q, anchor)
	failed, seen := 0, map[hash.Hash]struct{}{}
	for _, k := range keys {
		if _, dup := seen[k]; dup || k.IsZero() || live.holds(k) {
			continue
		}
		seen[k] = struct{}{}
		failed += cascadeGrantee(hctx, k, reason)
	}
	if failed > 0 {
		// A cap is unmarked: it still authorizes, which is the orphaned
		// state a recovery_signal is for.
		return &sideEffectFailure{
			subkind:   types.EventSubkindRecoverySignal,
			handlerID: HandlerIDRevokeLocalCaps,
			errCode:   "cap_revoke_failed", errDetail: fmt.Sprintf("%d controller caps were not marked", failed),
		}
	}
	return nil
}

// endsUnderAnchor: the ending's own quorum is this peer's trusts_quorum
// (repair set §7.11 amended, "both effects are judged under this peer's
// anchor"). A contact's ending moves a contacts entry (§9.4) and ends no
// capability here.
func endsUnderAnchor(hctx *handler.HandlerContext, a types.AttestationData) bool {
	anchor, ok := agentAnchor(hctx.Store, hctx.LocationIndex, hctx.LocalPeerID)
	return ok && a.Attesting == anchor
}

// revokeLocalCapsForAttested is a retirement's revoke: every local
// peer→controller cap issued for its target's attested key, and for the keys
// of the handoffs descending from the target — §6.4's cascade by grantee,
// read from the index (repair set §7.9, §7.11 rule 2 amended). Until cut E it
// marked the slot's cap only; until cut G it reached the target's key alone,
// at any quorum's retirement.
func (h *Handler) revokeLocalCapsForAttested(hctx *handler.HandlerContext, a types.AttestationData) *sideEffectFailure {
	if !endsUnderAnchor(hctx, a) {
		return nil
	}
	target, r := lifecycleTarget(hctx.Store, a)
	if r != nil || target.Hash.IsZero() {
		code := "target_cert_not_found"
		if r != nil && r.status != 404 {
			code = "properties_decode"
		}
		return &sideEffectFailure{
			subkind:   types.EventSubkindFailureObservation,
			handlerID: HandlerIDRevokeLocalCaps,
			errCode:   code,
		}
	}
	return h.endHolders(hctx, h.endedKeys(hctx, target), "process_attestation-revoke-cap")
}

// endedKeys: target's key and those of the handoffs descending from it.
func (h *Handler) endedKeys(hctx *handler.HandlerContext, target attestation.AttestationRef) []hash.Hash {
	h.mu.RLock()
	att, q := h.att, h.q
	h.mu.RUnlock()
	if att == nil || q == nil {
		return []hash.Hash{target.Data.Attested}
	}
	return descendantKeys(hctx.Store, hctx.LocationIndex, att.Index(), q, target)
}

// revokeLocalCapsForRotated is the revoke of a rotation of a controller of
// this peer's anchor:
//
//   - a recovery (repair set §7.11 rule 2) is the claim that the superseded
//     key is compromised: it ends its target, and every handoff descending
//     from it, and their keys' caps are marked. Until cut F a recovery only
//     minted for the new key.
//   - a handoff (§7.12 rule 3) moves its target's function from its
//     attesting key to its attested: once it counts on a road from
//     trusts_quorum, the attesting key's caps are marked unless it still
//     holds controller by another holder statement. Until cut G a handoff
//     ran no cap effect, and the old key kept its cap.
func (h *Handler) revokeLocalCapsForRotated(hctx *handler.HandlerContext, attHash hash.Hash, a types.AttestationData) *sideEffectFailure {
	if !IdentityConfersFunction(hctx.Store, a, types.FunctionController) {
		return nil
	}
	switch a.Kind() {
	case types.KindIdentityRotationRecovery:
		if !endsUnderAnchor(hctx, a) {
			return nil
		}
		target, r := lifecycleTarget(hctx.Store, a)
		if r != nil || target.Hash.IsZero() {
			return &sideEffectFailure{
				subkind:   types.EventSubkindFailureObservation,
				handlerID: HandlerIDRevokeLocalCaps,
				errCode:   "target_cert_not_found",
			}
		}
		return h.endHolders(hctx, h.endedKeys(hctx, target), "process_attestation-recovery-revoke-cap")
	case types.KindIdentityRotationHandoff:
		h.mu.RLock()
		att, q := h.att, h.q
		h.mu.RUnlock()
		anchor, ok := agentAnchor(hctx.Store, hctx.LocationIndex, hctx.LocalPeerID)
		if !ok || att == nil || q == nil {
			return nil
		}
		live := enumerateLiveControllerCerts(hctx.Store, hctx.LocationIndex, hctx.LocalPeerID, att.Index(), q, anchor)
		if _, onRoad := live.counted[attHash]; !onRoad {
			return nil
		}
		return h.endHolders(hctx, []hash.Hash{a.Attesting}, "process_attestation-handoff-revoke-cap")
	}
	return nil
}

// runArrivalCapEffects runs one accepted arrival's cap effects through the
// handler's own store and tree — an arrival has no request of identity's to
// write through — and emits phase 3's events for their failures.
func (h *Handler) runArrivalCapEffects(attHash hash.Hash, a types.AttestationData) {
	h.mu.RLock()
	cs, li, peerID := h.cs, h.li, h.peerID
	h.mu.RUnlock()
	if cs == nil || li == nil {
		return
	}
	hctx := handler.OwnCodeContext(cs, li, peerID, h.identityHash(), handlerPattern) // core -C Am. 8 §14: the handler's grant, never the peer's own act
	for _, f := range h.applyCapEffects(hctx, attHash, a) {
		_, _, _ = emitControllerEvent(hctx, f.subkind, f.handlerID, attHash, a.Kind(), f.errCode, f.errDetail)
	}
}

// peerConfigLive is IDENTITY repair set §7.6 rule 3's reader, in the shape of
// a policy entry's (capability.PolicyEntryLive): a record the peer wrote as
// its own act carries neither field and is live; one minted under a caller's
// capability is live while its expires_at has not passed and its
// minted_under is valid and unrevoked, read from durable state.
func peerConfigLive(pc types.IdentityPeerConfigData, cs store.ContentStore, li store.LocationIndex) bool {
	return capability.PolicyEntryLive(types.CapabilityPolicyEntryData{
		ExpiresAt:   pc.ExpiresAt,
		MintedUnder: pc.MintedUnder,
	}, cs, li)
}
