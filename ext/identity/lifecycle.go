package identity

import (
	"fmt"
	"log"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/attestation"
	"go.entitychurch.org/entity-core-go/ext/quorum"
)

// Companion DRAFT 15 item 55: a lifecycle event answers to the reader's own
// anchor, never to a chain's root. identity_topology_for judges a recovery
// or a retirement K-of-N over its own attesting quorum, and nothing tied
// target_cert to that quorum: Q′ signed a retirement of the victim's
// controller cert, it verified, and process_attestation revoked the
// victim's local peer→controller cap at the victim's own agent. That was
// live at go until this item.
//
// A chain's root is not an authority: a quorum certifies any key (item 54),
// so Q′ can end a chain from the victim's cert at Q′. The reader decides,
// with an anchor it holds, found without walking.

// lifecycleRefusal is why a lifecycle event is not applied: status 404 for
// a target that is not found, 400 attestation_not_verified for any other
// mismatch (item 52 — one code, and no reason a caller can branch on).
type lifecycleRefusal struct {
	status uint
	code   string
	msg    string
}

func (r *lifecycleRefusal) Error() string { return r.code + ": " + r.msg }

func notVerified(format string, args ...any) *lifecycleRefusal {
	return &lifecycleRefusal{status: 400, code: "attestation_not_verified", msg: fmt.Sprintf(format, args...)}
}

// lifecycleTarget is the target_cert of a handoff, recovery or retirement,
// found as any entity is found: held, or carried with the event and kept.
// (zero, nil) for a kind that names no target.
func lifecycleTarget(cs store.ContentStore, a types.AttestationData) (attestation.AttestationRef, *lifecycleRefusal) {
	switch a.Kind() {
	case types.KindIdentityRotationHandoff, types.KindIdentityRotationRecovery, types.KindIdentityRetirement:
	default:
		return attestation.AttestationRef{}, nil
	}
	var common struct {
		TargetCert hash.Hash `cbor:"target_cert"`
	}
	if err := types.DecodeProperties(a.Properties, &common); err != nil || common.TargetCert.IsZero() {
		return attestation.AttestationRef{}, notVerified("lifecycle event names no target_cert")
	}
	ref, err := loadAttestationRef(cs, common.TargetCert)
	if err != nil {
		return attestation.AttestationRef{}, &lifecycleRefusal{status: 404, code: "attestation_not_found",
			msg: "target_cert " + common.TargetCert.String()}
	}
	return ref, nil
}

// lifecycleBindings is item 55's reader-independent half:
//
//   - a recovery's old_handle MUST equal target_cert's attested, the key
//     that now holds the function — after a handoff, the handoff's
//     attested, so a recovery of a handoff binds;
//   - a handoff's attesting MUST equal target_cert's attested: the dual
//     signature already requires that key, and the field is then not a
//     second, unchecked claim.
func lifecycleBindings(cs store.ContentStore, a types.AttestationData) (attestation.AttestationRef, *lifecycleRefusal) {
	target, r := lifecycleTarget(cs, a)
	if r != nil || target.Hash.IsZero() {
		return target, r
	}
	switch a.Kind() {
	case types.KindIdentityRotationRecovery:
		var props types.IdentityRotationRecoveryProperties
		if err := types.DecodeProperties(a.Properties, &props); err != nil {
			return target, notVerified("recovery properties: %v", err)
		}
		if props.OldHandle != nil && !props.OldHandle.IsZero() && *props.OldHandle != target.Data.Attested {
			return target, notVerified("recovery old_handle is not target_cert's attested")
		}
	case types.KindIdentityRotationHandoff:
		if a.Attesting != target.Data.Attested {
			return target, notVerified("handoff attesting is not target_cert's attested")
		}
	}
	return target, nil
}

// agentAnchor is the reader's anchor as one of the identity's agents:
// peer-config's trusts_quorum, the anchor resolve_controller_for_grants
// already uses. False when this peer is not configured.
func agentAnchor(cs store.ContentStore, li store.LocationIndex, self crypto.PeerID) (hash.Hash, bool) {
	pc, ok := loadPeerConfig(cs, li, self)
	if !ok || pc.TrustsQuorum.IsZero() {
		return hash.Hash{}, false
	}
	return pc.TrustsQuorum, true
}

// loadPeerConfig reads this peer's bound peer-config; false when it is not
// configured, the binding does not decode, or the record is not one
// `configure` wrote. Every read of peer_config that confers anything comes
// through here — the arrival mints under controller_grants, and the agent
// anchor every recognition reads (trusts_quorum) — so a record bound by tree
// put, with a quorum, controllers or grants of the writer's choosing, confers
// nothing anywhere (binding-admits Am. 9 §22.2, the IDENTITY row;
// capability.PeerConfigAuthority). self is this peer, whose namespace the
// generation is named in. A read that fails cannot say, and the record is not
// trusted.
func loadPeerConfig(cs store.ContentStore, li store.LocationIndex, self crypto.PeerID) (types.IdentityPeerConfigData, bool) {
	var pc types.IdentityPeerConfigData
	pcHash, ok := li.Get(identityPeerConfigPath)
	if !ok {
		return pc, false
	}
	ent, ok := cs.Get(pcHash)
	if !ok {
		return pc, false
	}
	if err := ecf.Decode(ent.Data, &pc); err != nil {
		return pc, false
	}
	abs := capability.Canonicalize(identityPeerConfigPath, self)
	armed, err := store.RetainsUnder(store.DurableContent(cs), store.BoundEffect(abs, capability.PeerConfigAuthority(ent.ContentHash)))
	if err != nil || !armed {
		log.Printf("[identity] the peer_config at %s is not one configure wrote (read error: %v): it confers nothing (binding-admits §22.2)", abs, err)
		return types.IdentityPeerConfigData{}, false
	}
	return pc, true
}

// handleBearing is companion DRAFT 16 item 60: an identity-cert is
// handle-bearing iff it is function=identifier, or function=controller bound
// under system/identity/public/cert/. A controller under internal/cert/ is
// not, whether or not sub-controller chains end at it: an entry is keyed by
// what contacts hold, and in the four-key shape that is the identifier. A
// rotation (handoff or recovery) is handle-bearing iff its target_cert is.
// go decided by function alone until DRAFT 16, so a retirement of a
// four-key internal controller named the controller's own entry, which no
// contact holds.
func handleBearing(cs store.ContentStore, li store.LocationIndex, target attestation.AttestationRef) bool {
	for depth := 0; depth < attestation.DefaultMaxChainDepth; depth++ {
		switch target.Data.Kind() {
		case types.KindIdentityCert:
			var props types.IdentityCertProperties
			if types.DecodeProperties(target.Data.Properties, &props) != nil {
				return false
			}
			switch props.Function {
			case types.FunctionIdentifier:
				return true
			case types.FunctionController:
				return boundPublic(li, target.Hash, props.Mode)
			}
			return false
		case types.KindIdentityRotationHandoff, types.KindIdentityRotationRecovery:
			next, r := lifecycleTarget(cs, target.Data)
			if r != nil || next.Hash.IsZero() {
				return false
			}
			target = next
		default:
			return false
		}
	}
	return false
}

// boundPublic: the cert is bound under system/identity/public/cert/. A cert
// this reader holds at no tier path (carried with the event) is placed by
// its mode, which is where §5.3 binds it.
func boundPublic(li store.LocationIndex, h hash.Hash, mode string) bool {
	if at, ok := li.Get(publicCertPath(h)); ok && at == h {
		return true
	}
	if at, ok := li.Get(internalCertPath(h)); ok && at == h {
		return false
	}
	return mode == types.ModePublic
}

// namedHandle is the handle whose anchor judges a removal of target — a
// retirement (item 55) or a revocation (item 56): target's attested when it
// is handle-bearing, else its attesting. Named, never walked: a chain can
// pass through handles whose entries name different quorums.
func namedHandle(cs store.ContentStore, li store.LocationIndex, target attestation.AttestationRef) hash.Hash {
	if handleBearing(cs, li, target) {
		return target.Data.Attested
	}
	return target.Data.Attesting
}

// ownQuorumCertified is item 58's named lookup: handle is the attested of a
// statement on one of quorum's rotation roads for controller or identifier
// (repair set §7.12 rule 2; §8.4 item 58's handoff half) — so a handoff's
// new key is a handle Q certified. Two readings differ from §7.12's holders,
// and both are routed: it counts without asking whether a statement is
// ended, because deciding whether a recovery applies asks this, and
// identity_is_ended would ask it again (the landed anchor reads admissible
// and live only); and a link counts as well as a head, because a handed-off
// key is still a handle Q certified, and without it an entry seeded by that
// key's thief would refuse Q's own recovery at Q's agents.
func ownQuorumCertified(cs store.ContentStore, li store.LocationIndex, self crypto.PeerID, ix *attestation.Index, q *quorum.Handler, quorumID, handle hash.Hash) bool {
	return ownQuorumCertifiedRead(nowRead(), cs, li, self, ix, q, quorumID, handle)
}

// ownQuorumCertifiedRead is ownQuorumCertified for reader rd: the resolver's
// read (ctxOnly) carries its ctx and as_of into the certified walk.
func ownQuorumCertifiedRead(rd holderRead, cs store.ContentStore, li store.LocationIndex, self crypto.PeerID, ix *attestation.Index, q *quorum.Handler, quorumID, handle hash.Hash) bool {
	r := holderRead{ctx: rd.ctx, asOf: rd.asOf, ended: false, ctxOnly: rd.ctxOnly}
	for _, fn := range []string{types.FunctionController, types.FunctionIdentifier} {
		if functionHolders(r, cs, li, self, ix, q, quorumID, fn).onRoad(cs, handle) {
			return true
		}
	}
	return false
}

// ownAnchor is item 58: at a reader whose trusts_quorum is Q and Q certified
// the named handle, trusts_quorum alone decides — decided=true, and the
// anchor is Q. No contacts entry is consulted for that handle: only h's
// signature seeds an entry (item 54), and recovery exists for the case where
// h's key is stolen, so an entry the thief seeded would otherwise refuse Q's
// recovery and admit its own at the identity's own agents. go consulted the
// entry first until DRAFT 16.
func ownAnchor(cs store.ContentStore, li store.LocationIndex, self crypto.PeerID, ix *attestation.Index, q *quorum.Handler, named hash.Hash) (hash.Hash, bool) {
	return ownAnchorRead(nowRead(), cs, li, self, ix, q, named)
}

func ownAnchorRead(rd holderRead, cs store.ContentStore, li store.LocationIndex, self crypto.PeerID, ix *attestation.Index, q *quorum.Handler, named hash.Hash) (hash.Hash, bool) {
	anchor, ok := agentAnchor(cs, li, self)
	if !ok || named.IsZero() || !ownQuorumCertifiedRead(rd, cs, li, self, ix, q, anchor, named) {
		return hash.Hash{}, false
	}
	return anchor, true
}

// readerAnchorFor is the quorum removalAnswersToAnchor would accept for
// named at this reader: item 58's own anchor, else the contacts entry's
// quorum, else trusts_quorum.
func readerAnchorFor(cs store.ContentStore, li store.LocationIndex, self crypto.PeerID, ix *attestation.Index, q *quorum.Handler, named hash.Hash) (hash.Hash, bool) {
	if anchor, ok := ownAnchor(cs, li, self, ix, q, named); ok {
		return anchor, true
	}
	if entry, ok := li.Get(contactsQuorumPublishPath(named)); ok {
		if pub, ok := cachedPublish(cs, entry); ok {
			return pub.Attesting, true
		}
		return hash.Hash{}, false
	}
	return agentAnchor(cs, li, self)
}

// removalAnswersToAnchor judges a retirement (item 55) or a revocation (item
// 56) by quorum R of a target whose named handle is named, at this reader:
//
//   - the reader's own quorum certified named: trusts_quorum is R (item 58);
//   - else a contacts entry for named: its publish's quorum is R. A dead
//     entry applies it (item 59) — it removes a function and grants
//     nothing, and refusing it would keep trusted a cert its own quorum
//     wants dead;
//   - else trusts_quorum is R;
//   - neither: not applied (item 55's stated cost).
//
// K-of-N over R's current set is the event's own verification, which the
// caller has already run.
func removalAnswersToAnchor(cs store.ContentStore, li store.LocationIndex, self crypto.PeerID, ix *attestation.Index, q *quorum.Handler, named, r hash.Hash) *lifecycleRefusal {
	return removalAnswersToAnchorRead(nowRead(), cs, li, self, ix, q, named, r)
}

func removalAnswersToAnchorRead(rd holderRead, cs store.ContentStore, li store.LocationIndex, self crypto.PeerID, ix *attestation.Index, q *quorum.Handler, named, r hash.Hash) *lifecycleRefusal {
	if anchor, ok := ownAnchorRead(rd, cs, li, self, ix, q, named); ok {
		if anchor == r {
			return nil
		}
		return notVerified("the reader's own quorum certified the named handle and is not the event's quorum")
	}
	if entry, ok := li.Get(contactsQuorumPublishPath(named)); ok {
		pub, ok := cachedPublish(cs, entry)
		if !ok || pub.Attesting != r {
			return notVerified("the event does not answer to the contacts entry its target names")
		}
		return nil
	}
	if anchor, ok := agentAnchor(cs, li, self); ok && anchor == r {
		return nil
	}
	return notVerified("no anchor this reader holds for the target's identity is the event's quorum")
}

// lifecycleApplies is item 55 in full, for an event that has already passed
// identity_verify_cert: whether THIS reader applies it.
//
//   - handoff: the bindings, and its target has not been recovered or
//     retired (an applied one). The recovery exists because the old key is
//     not trusted, and a handoff by that key would undo it.
//   - recovery by R: the bindings, then one anchor. Where the reader's own
//     quorum certified old_handle, trusts_quorum is R and nothing else is
//     consulted (item 58). Otherwise a contact holding an entry for
//     old_handle judges it there — §9.4, the entry's quorum is R, the entry
//     is not dead, and K of its keys sign (items 46, 49, 50). A reader with
//     neither judges it as the identity's agent: trusts_quorum is R.
//   - retirement by R: removalAnswersToAnchor over the handle its target
//     names (items 58, 59, 60).
//
// A cert issued below a sub-controller has no entry at a contact, so its
// retirement does not reach contacts — a stated cost, not a guarantee.
func lifecycleApplies(v *verification, cs store.ContentStore, li store.LocationIndex, self crypto.PeerID, ix *attestation.Index, q *quorum.Handler, evHash hash.Hash, a types.AttestationData) *lifecycleRefusal {
	target, r := lifecycleBindings(cs, a)
	if r != nil || target.Hash.IsZero() {
		return r
	}
	switch a.Kind() {
	case types.KindIdentityRotationHandoff:
		if targetEnded(v, cs, li, self, ix, q, target.Hash) {
			return notVerified("handoff of a target that has been recovered or retired")
		}
		return nil
	case types.KindIdentityRotationRecovery:
		var props types.IdentityRotationRecoveryProperties
		_ = types.DecodeProperties(a.Properties, &props)
		if props.OldHandle != nil && !props.OldHandle.IsZero() {
			if anchor, ok := ownAnchor(cs, li, self, ix, q, *props.OldHandle); ok {
				if anchor == a.Attesting {
					return nil
				}
				return notVerified("the reader's own quorum certified old_handle and is not the recovery's quorum")
			}
			if _, ok := li.Get(contactsQuorumPublishPath(*props.OldHandle)); ok {
				if err := recoveryAnchored(cs, li, q, evHash, a); err != nil {
					return notVerified("%v", err)
				}
				return nil
			}
		}
	case types.KindIdentityRetirement:
		return removalAnswersToAnchor(cs, li, self, ix, q, namedHandle(cs, li, target), a.Attesting)
	}
	if anchor, ok := agentAnchor(cs, li, self); ok && anchor == a.Attesting {
		return nil
	}
	return notVerified("no anchor this reader holds for the target's identity is the event's quorum")
}

// targetEnded: an identity-rotation-recovery or identity-retirement of
// target verifies here and this reader applies it.
func targetEnded(v *verification, cs store.ContentStore, li store.LocationIndex, self crypto.PeerID, ix *attestation.Index, q *quorum.Handler, target hash.Hash) bool {
	return endedBy(v, cs, li, self, ix, q, target, types.KindIdentityRotationRecovery, types.KindIdentityRetirement)
}

// endedUnder: an identity-retirement or identity-rotation-recovery of target
// by quorumID verifies here. EXTENSION-IDENTITY §5.1: retiring a cert MUST
// update the indexes so that enumerate_live_* no longer returns it, and
// companion DRAFT 16 item 57 treats an applied recovery's target as a
// retired cert is — until DRAFT 16 a recovered controller stayed live, so
// configure kept minting the compromised key's cap and the resolver answered
// it about half the time. The recovery keeps the function: it reads it from
// the target's properties, not its liveness. The enumeration is under the
// quorum being configured, so that quorum is the anchor (item 55) — a first
// configure has no peer-config yet to read trusts_quorum from.
func endedUnder(v *verification, cs store.ContentStore, li store.LocationIndex, self crypto.PeerID, ix *attestation.Index, q *quorum.Handler, target, quorumID hash.Hash) bool {
	v = v.orNew()
	for _, kind := range []string{types.KindIdentityRetirement, types.KindIdentityRotationRecovery} {
		for _, h := range ix.FindByKind(kind) {
			ref, err := loadAttestationRef(cs, h)
			if err != nil || ref.Data.Attesting != quorumID {
				continue
			}
			t, r := lifecycleBindings(cs, ref.Data)
			if r != nil || t.Hash != target {
				continue
			}
			if v.cert(cs, li, self, ix, q, ref.Hash, ref.Data) == nil {
				return true
			}
		}
	}
	return false
}

// identityFindAuthorizing is identity's find_authorizing: the substrate's,
// under identity's admissible, keeping a candidate only where
// identity_verify_link passes for it (repair set §7.15 rule 1) and it is not
// recovered or retired at this reader (item 57). A refused candidate is never
// a link, so whether a cert verifies does not depend on the order chains
// are tried in. Every rotation that descends from an ended
// cert loses its chain with it — a handoff's chain walks through its
// target's attested — so the order in which a handoff and the recovery
// arrive changes nothing. The filter is here, not in admissible: admissible
// also decides supersession, and a retired successor must not revive what it
// superseded.
func identityFindAuthorizing(v *verification, cs store.ContentStore, li store.LocationIndex, self crypto.PeerID, ix *attestation.Index, q *quorum.Handler) attestation.FindAuthorizingFn {
	v = v.orNew()
	find := attestation.DefaultFindAuthorizingWith(cs, li, ix, 0, identityPolicy(cs, li, q))
	return func(peer hash.Hash) []attestation.AttestationRef {
		var out []attestation.AttestationRef
		for _, ref := range find(peer) {
			if v.link(cs, li, self, ix, q, ref) == nil && !targetEnded(v, cs, li, self, ix, q, ref.Hash) {
				out = append(out, ref)
			}
		}
		return out
	}
}

func endedBy(v *verification, cs store.ContentStore, li store.LocationIndex, self crypto.PeerID, ix *attestation.Index, q *quorum.Handler, target hash.Hash, kinds ...string) bool {
	v = v.orNew()
	for _, kind := range kinds {
		for _, h := range ix.FindByKind(kind) {
			ref, err := loadAttestationRef(cs, h)
			if err != nil {
				continue
			}
			var common struct {
				TargetCert hash.Hash `cbor:"target_cert"`
			}
			if types.DecodeProperties(ref.Data.Properties, &common) != nil || common.TargetCert != target {
				continue
			}
			if v.cert(cs, li, self, ix, q, ref.Hash, ref.Data) != nil {
				continue
			}
			if lifecycleApplies(v, cs, li, self, ix, q, ref.Hash, ref.Data) == nil {
				return true
			}
		}
	}
	return false
}

// revokedUnderRead is §3.6 step 3 for the resolver's read: a revocation of
// ref verified as its revoker's statement and live at rd.asOf, both under
// rd.ctx, by an authorized revoker judged through the same read. A
// revocation by ref's own issuer is liveness's, which the read already asks.
func revokedUnderRead(rd holderRead, cs store.ContentStore, li store.LocationIndex, self crypto.PeerID, ix *attestation.Index, q *quorum.Handler, ref attestation.AttestationRef) bool {
	for _, rh := range attestation.FindRevocationsFor(ix, ref.Hash) {
		rev, err := loadAttestationRef(cs, rh)
		if err != nil || !attestation.VerifiedAsAt(rd.ctx, cs, li, ix, rev, rev.Data.Attesting, rd.asOf) ||
			!attestation.IsAttestationLiveCtx(rd.ctx, cs, li, ix, rev.Hash, rev.Data, rd.asOf, attestation.Policy{}) {
			continue
		}
		if removalAnswersToAnchorRead(rd, cs, li, self, ix, q, namedHandle(cs, li, ref), rev.Data.Attesting) == nil {
			return true
		}
	}
	return false
}
