package identity

import (
	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// applyCapEffects is §6.3 phase 2's two local capability effects, for one
// accepted statement, on every road that runs phase 2: an invoked
// process_attestation and an arrival (sync, or any binding another peer
// causes). They are the effects no identity verdict reads, so the arrival
// pass runs them once per write, after its fixed point, for the statements
// still accepted there — never on a statement's first acceptance (repair set
// §7.2's "or any side effect"; rust's apply_cap_effects after its arrival
// loop, py's _EFFECTS_CAPS pass). Until G-A2 (arch's G-R38-2) the arrival road
// ran neither: a retirement that arrived by sync left the retired controller's
// local peer→controller cap authorizing, since dispatch re-checks no liveness.
//
//	(identity-retirement, *)          → revoke_local_caps_for_attested
//	(controller-conferring statement) → maybe_issue_local_controller_cap
//
// Returns the failures for phase 3.
func (h *Handler) applyCapEffects(hctx *handler.HandlerContext, attHash hash.Hash, a types.AttestationData) []sideEffectFailure {
	switch a.Kind() {
	case types.KindIdentityCert, types.KindIdentityRotationRecovery:
		if f := h.maybeIssueLocalControllerCap(hctx, attHash, a); f != nil {
			return []sideEffectFailure{*f}
		}
	case types.KindIdentityRetirement:
		if f := revokeLocalCapsForAttested(hctx, a); f != nil {
			return []sideEffectFailure{*f}
		}
	}
	return nil
}

// maybeIssueLocalControllerCap mints this peer's peer→controller cap for the
// key a statement makes a controller, exactly where configure's phase 4 would:
// the statement is one of enumerateLiveControllerCerts under this peer's
// trusts_quorum (a top-level controller cert, or a recovery of one, verified,
// not ended, live), and the cap carries peer-config's controller_grants.
// Another quorum's controller is minted nothing (item 55 on the grant side).
// The mint is content-deterministic, so a re-sync rebinds the same cap — and a
// key whose cap was revoked is re-minted to the same, still-revoked, hash.
func (h *Handler) maybeIssueLocalControllerCap(hctx *handler.HandlerContext, attHash hash.Hash, a types.AttestationData) *sideEffectFailure {
	h.mu.RLock()
	kp, self, ready, att, q := h.keypair, h.identity, h.ready, h.att, h.q
	h.mu.RUnlock()
	if !ready || att == nil || q == nil {
		return nil
	}
	pc, ok := loadPeerConfig(hctx.Store, hctx.LocationIndex)
	if !ok || pc.TrustsQuorum.IsZero() || a.Attesting != pc.TrustsQuorum {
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
	for _, c := range enumerateLiveControllerCerts(hctx.Store, hctx.LocationIndex, att.Index(), q, pc.TrustsQuorum) {
		if c.Hash != attHash {
			continue
		}
		w := &hctxWriter{hctx: hctx, local: self.ContentHash}
		if _, err := issueLocalPeerToControllerCap(w, kp, self, c.Data.Attested, pc.ControllerGrants, pc.ExpiresAt); err != nil {
			return &sideEffectFailure{
				subkind:   types.EventSubkindFailureObservation,
				handlerID: HandlerIDIssueLocalControllerCap,
				errCode:   "cap_issue_failed", errDetail: err.Error(),
			}
		}
		return nil
	}
	return nil
}

// revokeLocalCapsForAttested revokes the local peer→controller cap issued for
// a retirement's target's attested key: core rev 3 S-7, the marker revokes and
// the unbind is housekeeping.
func revokeLocalCapsForAttested(hctx *handler.HandlerContext, a types.AttestationData) *sideEffectFailure {
	var props types.IdentityRetirementProperties
	if err := types.DecodeProperties(a.Properties, &props); err != nil {
		return &sideEffectFailure{
			subkind:   types.EventSubkindFailureObservation,
			handlerID: HandlerIDRevokeLocalCaps,
			errCode:   "properties_decode", errDetail: err.Error(),
		}
	}
	if props.TargetCert.IsZero() {
		return nil
	}
	targetEnt, ok := hctx.Store.Get(props.TargetCert)
	if !ok {
		return &sideEffectFailure{
			subkind:   types.EventSubkindFailureObservation,
			handlerID: HandlerIDRevokeLocalCaps,
			errCode:   "target_cert_not_found",
			errDetail: props.TargetCert.String(),
		}
	}
	targetData, err := types.AttestationDataFromEntity(targetEnt)
	if err != nil {
		return &sideEffectFailure{
			subkind:   types.EventSubkindFailureObservation,
			handlerID: HandlerIDRevokeLocalCaps,
			errCode:   "target_decode", errDetail: err.Error(),
		}
	}
	capPath := localPeerToControllerCapPath(targetData.Attested)
	if capHash, bound := hctx.LocationIndex.Get(capPath); bound {
		if _, err := hctx.RevokeCapability(capHash, "process_attestation-revoke-cap"); err != nil {
			// The cap is bound and unmarked: it still authorizes, which is
			// the orphaned state a recovery_signal is for.
			return &sideEffectFailure{
				subkind:   types.EventSubkindRecoverySignal,
				handlerID: HandlerIDRevokeLocalCaps,
				errCode:   "cap_revoke_failed", errDetail: err.Error(),
			}
		}
	}
	hctx.TreeRemove(capPath, "process_attestation-revoke-cap")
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
	hctx := &handler.HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: peerID, HandlerPattern: handlerPattern}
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
