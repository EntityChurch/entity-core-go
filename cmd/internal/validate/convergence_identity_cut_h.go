package validate

import (
	"context"
	"encoding/hex"
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/identity"
	identitysdk "go.entitychurch.org/entity-core-go/ext/identity/sdk"
	"go.entitychurch.org/entity-core-go/ext/role"
	rolesdk "go.entitychurch.org/entity-core-go/ext/role/sdk"
)

// IDENTITY repair set §7.14 (arch ROUTING-2026-11-10-b §2; cut H): cut G's
// five readings, ruled. Each check-set line of §7.12 (amended) and §7.14 is a
// row here.
//
//   - §7.14 item 1 (§7.12 rule 1 amended): an ended next step still makes its
//     target a link, so a recovery or retirement of a handoff revives nothing.
//     A revocation of the handoff is not live, and the cert it rotated is the
//     head again. Cut G built and pinned the revival at all three seats.
//   - item 2: Q's recoveries are roots of the anchor's certified check.
//   - item 3: (revocation, *) → revoke_local_caps_for_attested, only for a
//     revocation that counts.
//   - item 5: ROLE §4.7 recognition is identity_verify_cert.
//
// The IDENTITY rows use identity_r81's rig: configured under P trusting Q
// with no controller cert, Q's public controller cert for C arrives by
// system/tree:merge and mints K_C; H is C's handoff of that cert to N. A cap
// is judged by its controller PRESENTING it: admitted (200) or refused (403).

const (
	rowR82RecoveryOfHandoff   = "identity_r82_a_recovery_of_the_handoff_revives_nothing"
	rowR82RetirementOfHandoff = "identity_r82_a_retirement_of_the_handoff_mints_no_key_on_its_road"
	rowR82RevokedHandoff      = "identity_r82_a_revocation_of_the_handoff_makes_the_rotated_cert_the_head_again"
	rowR82RecoverTwice        = "identity_r82_q_recovers_its_recovered_controller_again_past_a_foreign_entry"
	rowR82SyncedRevocation    = "identity_r82_a_revocation_arriving_by_sync_ends_the_controller_cap"
	rowR82RevocationRoad      = "identity_r82_a_revocation_arriving_after_a_handoff_ends_the_new_keys_cap"
	rowR82UnverifiedRevoke    = "identity_r82_a_revocation_that_does_not_verify_ends_nothing"

	rowRole82Handoff = "role_recognition_follows_a_handoff_through_the_verifier"
	rowRole82Foreign = "role_recognition_refuses_a_chain_ending_at_an_untrusted_quorum"

	rowQR82Resolver = "identity_resolved_a_recovery_of_the_handoff_resolves_the_recovery_key"
)

func addIdentityCutHRows(r *CheckRunner, ctx context.Context, a *PeerClient, suffix string) {
	r.Declare(rowR82RecoveryOfHandoff, "EXTENSION-IDENTITY §4.3, §3.6 identity_is_ended, §6.3 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.12 rule 1 (amended 2026-11-10) and §7.14 item 1 — after identity_r81_a_handoff_arriving_by_sync's H (C → N), Q's identity-rotation-recovery of H to M (old_handle N) arrives by system/tree:merge → N presenting K_N is refused 403, M's cap is minted and admitted 200, C presenting K_C stays refused 403, and a configure under a fresh P mints one cap, M's. An ended next step still makes its target a link: nothing revives")
	r.Declare(rowR82RetirementOfHandoff, "EXTENSION-IDENTITY §4.3, §3.6 identity_is_ended, §6.3 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.12 rule 1 (amended 2026-11-10) control, §7.14 item 1 — after H (C → N), Q's identity-retirement of H arrives by system/tree:merge → K_N 403, and a configure under a fresh P mints no cap: no key on that road holds")
	r.Declare(rowR82RevokedHandoff, "EXTENSION-IDENTITY §4.3, §3.6, §6.3 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.12 rule 1 (amended 2026-11-10) control, §7.14 items 1 and 3 — after H (C → N), C's revocation of H (signed by C) arrives by system/tree:merge → N presenting K_N is refused 403, and a configure under a fresh P mints one cap, C's. A revoked handoff is not live, and the cert it rotated is the head again")
	r.Declare(rowR82RecoverTwice, "EXTENSION-IDENTITY §3.6 identity_anchor_for, §9.4 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.14 item 2 — Q's recovery R of C's cert to N arrives (N's cap minted); a quorum-publish by Q′ naming handle N, signed by Q′'s member and by N, arrives and seeds the contacts entry for N; then Q's recovery of R to M (old_handle N) arrives → it stays bound (applied), M's cap is minted and admitted 200, and K_N is refused 403. Q's recoveries are roots of the certified check, so another quorum's entry never judges Q's controller here")
	r.Declare(rowR82SyncedRevocation, "EXTENSION-IDENTITY §6.3, §6.4 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.14 item 3— holding K_C, Q's revocation of C's cert (signed by Q's member) arrives by system/tree:merge → C presenting K_C is refused 403. (revocation, *) → revoke_local_caps_for_attested runs on the arrival road, not only in revoke_attestation")
	r.Declare(rowR82RevocationRoad, "EXTENSION-IDENTITY §6.3, §6.4 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.14 item 3 control, with §7.11 rule 2's reach — after H (C → N), Q's revocation of C's cert arrives by system/tree:merge → N presenting K_N is refused 403: the revocation reaches every handoff descending from what it revokes")
	r.Declare(rowR82UnverifiedRevoke, "EXTENSION-IDENTITY §3.6 step 3, §6.3 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.14 item 3 control, with §7.4 (phase 2a never unbinds a revocation) — holding K_C, a revocation of C's cert attesting Q but signed by a key outside Q arrives by system/tree:merge and stays bound → C presenting K_C is still admitted 200. A revocation that does not count marks nothing")

	r.Declare(rowQR82Resolver, "EXTENSION-IDENTITY §3.6 walk_cert_chain_to_current_controller, EXTENSION-QUORUM §4.2 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.12 rule 1 (amended 2026-11-10) and §7.14 item 1 — on identity_r81's rig, identity-resolved G = [Q]. Control: after H (C → N), N's statement is valid as G's and C's is not. Q's identity-rotation-recovery of H to M (old_handle N) arrives by system/tree:merge → M's statement is valid as G's, and neither N's nor C's is. A recovery of a handoff revives nothing, so the resolver answers the recovery's key")

	base := "validate/r82/" + suffix
	r.Run(rowR82RecoveryOfHandoff, func() CheckOutcome { return r82RecoveryOfHandoff(ctx, a, base+"/recovery") })
	r.Run(rowR82RetirementOfHandoff, func() CheckOutcome { return r82RetirementOfHandoff(ctx, a, base+"/retirement") })
	r.Run(rowR82RevokedHandoff, func() CheckOutcome { return r82RevokedHandoff(ctx, a, base+"/revoked") })
	r.Run(rowR82RecoverTwice, func() CheckOutcome { return r82RecoverTwice(ctx, a, base+"/twice") })
	r.Run(rowR82SyncedRevocation, func() CheckOutcome { return r82SyncedRevocation(ctx, a, base+"/revocation") })
	r.Run(rowR82RevocationRoad, func() CheckOutcome { return r82RevocationRoad(ctx, a, base+"/road") })
	r.Run(rowR82UnverifiedRevoke, func() CheckOutcome { return r82UnverifiedRevocation(ctx, a, base+"/unverified") })
	r.Run(rowQR82Resolver, func() CheckOutcome { return qr82Resolver(ctx, a, base+"/resolver") })
}

// r82ArriveBound sends att by system/tree:merge at its public tier path with
// every signer's signature carried, and reports whether it is still bound
// afterwards. A merge refused outright is a refusal too.
func r82ArriveBound(ctx context.Context, a *PeerClient, att types.AttestationData, signers ...multiSigSigner) (hash.Hash, bool, error) {
	ent, err := att.ToEntity()
	if err != nil {
		return hash.Hash{}, false, err
	}
	var extras []entity.Entity
	for _, s := range signers {
		sig, err := signatureBy(s, ent.ContentHash)
		if err != nil {
			return hash.Hash{}, false, err
		}
		extras = append(extras, sig, s.identity)
	}
	bare := identity.PublicCertPath(ent.ContentHash)
	st, _, err := mergeAt(ctx, a, []mergeBinding{{peerPath(a, bare), ent}}, extras)
	if err != nil {
		return hash.Hash{}, false, err
	}
	if st != 200 {
		return ent.ContentHash, false, nil
	}
	ok, err := capBoundAt(ctx, a, bare)
	return ent.ContentHash, ok, err
}

func r82Revocation(attesting, target hash.Hash) types.AttestationData {
	props, _ := types.EncodeProperties(struct {
		Kind string `cbor:"kind"`
	}{Kind: types.KindRevocation})
	return types.AttestationData{Attesting: attesting, Attested: target, Properties: props}
}

func r82Recovery(q, target, oldHandle hash.Hash, to multiSigSigner) types.AttestationData {
	props, _ := types.EncodeProperties(types.IdentityRotationRecoveryProperties{
		Kind: types.KindIdentityRotationRecovery, TargetCert: target, OldHandle: &oldHandle})
	return types.AttestationData{Attesting: q, Attested: to.identity.ContentHash, Properties: props}
}

// r82Handed is r81Start, then H (C → N) by tree:merge, required to have moved
// the cap. Returns H, K_C and K_N.
func r82Handed(ctx context.Context, a *PeerClient, g *gc79Rig, n multiSigSigner) (hash.Hash, gc79Held, gc79Held, *CheckOutcome) {
	cert, kc, o := r81Start(ctx, a, g)
	if o != nil {
		return hash.Hash{}, gc79Held{}, gc79Held{}, o
	}
	hh, err := r81ArriveSigned(ctx, a, r81Handoff(g.id.c, n, cert), g.id.c, n)
	if err != nil {
		o := fixtureFail(fmt.Errorf("C's handoff to N: %w", err))
		return hash.Hash{}, gc79Held{}, gc79Held{}, &o
	}
	if o := r81Moved(ctx, a, g, kc, n, "by tree:merge"); o != nil {
		// A seat without §7.12 fails here; that is cut G's row, not this one.
		f := fixtureFail(fmt.Errorf("the handoff did not move the cap, so what follows it measures nothing: %s", o.message))
		return hash.Hash{}, gc79Held{}, gc79Held{}, &f
	}
	kn, err := g.heldBy(ctx, n)
	if err != nil {
		o := fixtureFail(err)
		return hash.Hash{}, gc79Held{}, gc79Held{}, &o
	}
	return hh, kc, kn, nil
}

// r82ConfigureMints configures under a fresh P trusting Q and reports, of
// keys, which the configure minted for (its cap at the key's slot is among
// those it reports), and how many caps it reported in all.
func r82ConfigureMints(ctx context.Context, a *PeerClient, g *gc79Rig, keys ...multiSigSigner) (map[hash.Hash]bool, int, *CheckOutcome) {
	p, err := cr76MintCaller(g.a, g.base)
	if err != nil {
		o := fixtureFail(err)
		return nil, 0, &o
	}
	st, code, cfg, err := cr76Configure(g.a, p, types.IdentityConfigureRequestData{TrustsQuorum: g.id.q, ControllerGrants: g.grants})
	if err != nil {
		o := fixtureFail(err)
		return nil, 0, &o
	}
	if st != 200 {
		o := fixtureFail(fmt.Errorf("the configure answered %d %q", st, code))
		return nil, 0, &o
	}
	reported := map[hash.Hash]bool{}
	for _, c := range cfg.LocalPeerToControllerCaps {
		reported[c] = true
	}
	minted := map[hash.Hash]bool{}
	for _, k := range keys {
		if ent, _, err := cr76ReadCap(ctx, a, k.identity.ContentHash); err == nil && reported[ent.ContentHash] {
			minted[k.identity.ContentHash] = true
		}
	}
	return minted, len(cfg.LocalPeerToControllerCaps), nil
}

func r82RecoveryOfHandoff(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	g, qd, err := r80Rig(ctx, a, base)
	if err != nil {
		return fixtureFail(err)
	}
	defer g.leaveLive()
	ks, err := qd.keys(2)
	if err != nil {
		return fixtureFail(err)
	}
	n, m := ks[0], ks[1]
	hh, kc, kn, o := r82Handed(ctx, a, g, n)
	if o != nil {
		return *o
	}
	if _, err := r80Arrive(ctx, a, r82Recovery(g.id.q, hh, n.identity.ContentHash, m), g.id.m); err != nil {
		return fixtureFail(fmt.Errorf("Q's recovery of H to M: %w", err))
	}
	if fault, err := g.as(n).expect(ctx, []gc79Want{{"K_N (the handoff's key's)", kn, 403, "a recovery of the handoff ends its road (§3.6 identity_is_ended, repair set §7.11 rule 2 amended)"}}); err != nil {
		return fixtureFail(err)
	} else if fault != "" {
		return FailCheck(fault)
	}
	if _, o := r81Minted(ctx, a, g, m, "Q's recovery of H to M was accepted and minted M no cap (repair set §7.11 rule 1)"); o != nil {
		return *o
	}
	if fault, err := g.expect(ctx, []gc79Want{{"K_C (the handed-off key's)", kc, 403, "a recovery of the handoff does not revive the key that handed off (repair set §7.14 item 1)"}}); err != nil {
		return fixtureFail(err)
	} else if fault != "" {
		return FailCheck(fault)
	}
	minted, total, o := r82ConfigureMints(ctx, a, g, g.id.c, n, m)
	if o != nil {
		return *o
	}
	if minted[g.id.c.identity.ContentHash] {
		return FailCheck("a configure after Q's recovery of C's handoff minted C a cap: C's handoff is ended, not undone, so C is still a link and holds nothing (repair set §7.12 rule 1 amended, §7.14 item 1). Reviving C returns the function to the key that handed it off — to the thief, when that key was the leak")
	}
	if !minted[m.identity.ContentHash] || total != 1 {
		return FailCheck(fmt.Sprintf("a configure after Q's recovery of C's handoff reported %d caps, M's among them=%v; want M's alone", total, minted[m.identity.ContentHash]))
	}
	return PassCheck("after H (C → N), Q's recovery of H to M → K_N 403, K_M 200, K_C stays 403, and configure mints M's cap alone")
}

func r82RetirementOfHandoff(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	g, qd, err := r80Rig(ctx, a, base)
	if err != nil {
		return fixtureFail(err)
	}
	defer g.leaveLive()
	ks, err := qd.keys(1)
	if err != nil {
		return fixtureFail(err)
	}
	n := ks[0]
	hh, _, kn, o := r82Handed(ctx, a, g, n)
	if o != nil {
		return *o
	}
	props, err := types.EncodeProperties(types.IdentityRetirementProperties{Kind: types.KindIdentityRetirement, TargetCert: hh})
	if err != nil {
		return fixtureFail(err)
	}
	if _, err := r80Arrive(ctx, a, types.AttestationData{Attesting: g.id.q, Attested: n.identity.ContentHash, Properties: props}, g.id.m); err != nil {
		return fixtureFail(fmt.Errorf("Q's retirement of H: %w", err))
	}
	if fault, err := g.as(n).expect(ctx, []gc79Want{{"K_N (the retired key's)", kn, 403, "a retirement ends the road's head (repair set §7.11 rule 2 amended)"}}); err != nil {
		return fixtureFail(err)
	} else if fault != "" {
		return FailCheck(fault)
	}
	minted, total, o := r82ConfigureMints(ctx, a, g, g.id.c, n)
	if o != nil {
		return *o
	}
	if minted[g.id.c.identity.ContentHash] {
		return FailCheck("a configure after Q's retirement of C's handoff minted C a cap: a retirement of the road's head hands the function back to the key that gave it up (repair set §7.14 item 1)")
	}
	if total != 0 {
		return FailCheck(fmt.Sprintf("a configure after Q's retirement of C's handoff reported %d caps; want none on that road", total))
	}
	return PassCheck("after H (C → N), Q's retirement of H → K_N 403, and configure mints no cap")
}

func r82RevokedHandoff(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	g, qd, err := r80Rig(ctx, a, base)
	if err != nil {
		return fixtureFail(err)
	}
	defer g.leaveLive()
	ks, err := qd.keys(1)
	if err != nil {
		return fixtureFail(err)
	}
	n := ks[0]
	hh, _, kn, o := r82Handed(ctx, a, g, n)
	if o != nil {
		return *o
	}
	if _, err := r80Arrive(ctx, a, r82Revocation(g.id.c.identity.ContentHash, hh), g.id.c); err != nil {
		return fixtureFail(fmt.Errorf("C's revocation of H: %w", err))
	}
	if fault, err := g.as(n).expect(ctx, []gc79Want{{"K_N (the revoked handoff's key's)", kn, 403, "a revocation of the handoff that counts, arriving by sync, ends its key's cap (repair set §7.14 item 3)"}}); err != nil {
		return fixtureFail(err)
	} else if fault != "" {
		return FailCheck(fault)
	}
	minted, total, o := r82ConfigureMints(ctx, a, g, g.id.c, n)
	if o != nil {
		return *o
	}
	if minted[n.identity.ContentHash] {
		return FailCheck("a configure after C's revocation of its handoff minted N a cap: a revoked handoff is not live (repair set §7.12 rule 1 amended)")
	}
	if !minted[g.id.c.identity.ContentHash] || total != 1 {
		return FailCheck(fmt.Sprintf("a configure after C's revocation of its handoff reported %d caps, C's among them=%v; want C's alone: the cert the handoff rotated is the head again (repair set §7.14 item 1)", total, minted[g.id.c.identity.ContentHash]))
	}
	return PassCheck("after H (C → N), C's revocation of H → K_N 403, and configure mints C's cap alone")
}

func r82RecoverTwice(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	g, qd, err := r80Rig(ctx, a, base)
	if err != nil {
		return fixtureFail(err)
	}
	defer g.leaveLive()
	other, err := cr76NewQuorum(ctx, a, qd, "other")
	if err != nil {
		return fixtureFail(err)
	}
	ks, err := qd.keys(2)
	if err != nil {
		return fixtureFail(err)
	}
	n, m := ks[0], ks[1]
	cert, _, o := r81Start(ctx, a, g)
	if o != nil {
		return *o
	}
	r1, err := r80Arrive(ctx, a, r82Recovery(g.id.q, cert, g.id.c.identity.ContentHash, n), g.id.m)
	if err != nil {
		return fixtureFail(fmt.Errorf("Q's recovery of C to N: %w", err))
	}
	if _, o := r81Minted(ctx, a, g, n, "control: Q's recovery of C to N minted N no cap (repair set §7.11 rule 1), so a second recovery has no cap to move"); o != nil {
		return *o
	}
	kn, err := g.heldBy(ctx, n)
	if err != nil {
		return fixtureFail(err)
	}
	// Q′'s publish naming handle N, signed by Q′'s member and by N: the
	// entry seeding needs only the handle's own signature (§9.4), so whoever
	// holds N can seed it.
	handle := n.identity.ContentHash
	pprops, err := types.EncodeProperties(types.QuorumPublishProperties{
		Kind: types.KindQuorumPublish, Signers: ids(other.m), Threshold: 1, PublishedHandle: &handle})
	if err != nil {
		return fixtureFail(err)
	}
	pub, err := types.AttestationData{Attesting: other.q, Attested: other.q, Properties: pprops}.ToEntity()
	if err != nil {
		return fixtureFail(err)
	}
	var extras []entity.Entity
	for _, s := range []multiSigSigner{other.m, n} {
		sig, err := signatureBy(s, pub.ContentHash)
		if err != nil {
			return fixtureFail(err)
		}
		extras = append(extras, sig, s.identity)
	}
	ev := "system/quorum/" + hex.EncodeToString(other.q.Bytes()) + "/event/" + hex.EncodeToString(pub.ContentHash.Bytes())
	if st, code, err := mergeAt(ctx, a, []mergeBinding{{peerPath(a, ev), pub}}, extras); err != nil || st != 200 {
		return fixtureFail(fmt.Errorf("Q′'s publish naming N by tree:merge: status=%d %q err=%v", st, code, err))
	}
	entryPath := "system/identity/contacts/" + hex.EncodeToString(handle.Bytes()) + "/quorum-publish"
	if ent, _, err := a.TreeGet(ctx, entryPath); err != nil || ent.ContentHash != pub.ContentHash {
		return fixtureFail(fmt.Errorf("Q′'s publish naming N, signed by N, did not seed the contacts entry for N (§9.4), so the row has no foreign entry to be judged by: err=%v", err))
	}
	if _, bound, err := r82ArriveBound(ctx, a, r82Recovery(g.id.q, r1, n.identity.ContentHash, m), g.id.m); err != nil {
		return fixtureFail(fmt.Errorf("Q's recovery of R to M: %w", err))
	} else if !bound {
		return FailCheck("Q's recovery of its own recovery R (old_handle N) was refused while Q′ holds the contacts entry for N: Q's recoveries are not roots of the certified check, so another quorum judged Q's controller at Q's own agent (repair set §7.14 item 2)")
	}
	if _, o := r81Minted(ctx, a, g, m, "Q's second recovery was applied and minted M no cap (repair set §7.11 rule 1)"); o != nil {
		return *o
	}
	if fault, err := g.as(n).expect(ctx, []gc79Want{{"K_N (the twice-recovered key's)", kn, 403, "Q's recovery of R ends N's road (repair set §7.11 rule 2 amended)"}}); err != nil {
		return fixtureFail(err)
	} else if fault != "" {
		return FailCheck(fault)
	}
	return PassCheck("Q recovers C to N, Q′'s publish seeds the entry for N, Q recovers R to M → applied, K_M 200, K_N 403")
}

func r82SyncedRevocation(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	g, _, err := r80Rig(ctx, a, base)
	if err != nil {
		return fixtureFail(err)
	}
	defer g.leaveLive()
	cert, kc, o := r81Start(ctx, a, g)
	if o != nil {
		return *o
	}
	if _, err := r80Arrive(ctx, a, r82Revocation(g.id.q, cert), g.id.m); err != nil {
		return fixtureFail(fmt.Errorf("Q's revocation of C's cert: %w", err))
	}
	if fault, err := g.expect(ctx, []gc79Want{{"K_C", kc, 403, "Q's revocation of C's cert arrived by sync and counts, so C's cap is unpresentable by the write's fixed point (repair set §7.14 item 3): a cascade inside revoke_attestation alone leaves it presentable"}}); err != nil {
		return fixtureFail(err)
	} else if fault != "" {
		return FailCheck(fault)
	}
	return PassCheck("K_C 200; Q's revocation of C's cert arrives by sync → K_C 403")
}

func r82RevocationRoad(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	g, qd, err := r80Rig(ctx, a, base)
	if err != nil {
		return fixtureFail(err)
	}
	defer g.leaveLive()
	ks, err := qd.keys(1)
	if err != nil {
		return fixtureFail(err)
	}
	n := ks[0]
	cert, kc, o := r81Start(ctx, a, g)
	if o != nil {
		return *o
	}
	if _, err := r81ArriveSigned(ctx, a, r81Handoff(g.id.c, n, cert), g.id.c, n); err != nil {
		return fixtureFail(fmt.Errorf("C's handoff to N: %w", err))
	}
	if o := r81Moved(ctx, a, g, kc, n, "by tree:merge"); o != nil {
		return fixtureFail(fmt.Errorf("the handoff did not move the cap, so a revocation after it measures nothing: %s", o.message))
	}
	kn, err := g.heldBy(ctx, n)
	if err != nil {
		return fixtureFail(err)
	}
	if _, err := r80Arrive(ctx, a, r82Revocation(g.id.q, cert), g.id.m); err != nil {
		return fixtureFail(fmt.Errorf("Q's revocation of C's cert: %w", err))
	}
	if fault, err := g.as(n).expect(ctx, []gc79Want{{"K_N (the handoff's key's)", kn, 403, "Q's revocation of C's cert reaches every handoff descending from it (repair set §7.14 item 3, §7.11 rule 2's reach)"}}); err != nil {
		return fixtureFail(err)
	} else if fault != "" {
		return FailCheck(fault)
	}
	return PassCheck("after H (C → N), Q's revocation of C's cert arrives by sync → K_N 403")
}

func r82UnverifiedRevocation(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	g, qd, err := r80Rig(ctx, a, base)
	if err != nil {
		return fixtureFail(err)
	}
	defer g.leaveLive()
	ks, err := qd.keys(1)
	if err != nil {
		return fixtureFail(err)
	}
	stranger := ks[0]
	cert, kc, o := r81Start(ctx, a, g)
	if o != nil {
		return *o
	}
	if _, err := r80Arrive(ctx, a, r82Revocation(g.id.q, cert), stranger); err != nil {
		return fixtureFail(fmt.Errorf("the unverifiable revocation of C's cert (repair set §7.4: phase 2a never unbinds one): %w", err))
	}
	// A seat may cascade after the merge answers: give it the time settle
	// gives a 403, then require 200.
	time.Sleep(2 * time.Second)
	if fault, err := g.expect(ctx, []gc79Want{{"K_C", kc, 200, "a revocation that does not verify counts toward nothing and marks nothing (repair set §7.14 item 3); a marker is never undone"}}); err != nil {
		return fixtureFail(err)
	} else if fault != "" {
		return FailCheck(fault)
	}
	return PassCheck("a revocation of C's cert signed outside Q arrives and stays bound → K_C still 200")
}

// addRoleCutHRows is §7.14 item 5: ROLE §4.7 recognition is
// identity_verify_cert, with the chain's quorum link the reader's
// trusts_quorum or a contacts entry's quorum. It rewrites peer-config and the
// initial-grant policy, like role_recognition_counts_only_signed_certs.
func addRoleCutHRows(r *CheckRunner, ctx context.Context, a *PeerClient, suffix string) {
	r.Declare(rowRole82Handoff, "EXTENSION-ROLE §4.7 recognize-on-attestation with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.14 item 5 — identity_required, trusting Q with Q's controller cert for C. Control: an agent cert signed by C → the connecting agent gets the default-role grants. C's identity-rotation-handoff of that cert to N is created (signed by C and N); an agent cert signed by N → its agent gets them too. Recognition is identity_verify_cert, which follows a handoff's key")
	r.Declare(rowRole82Foreign, "EXTENSION-ROLE §4.7 recognize-on-attestation with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.14 item 5 control — identity_required, trusting Q. Q′, a quorum the reader neither trusts nor holds a contacts entry for, certifies X as controller (signed by Q′'s member); an agent cert signed by X, which verifies → its agent gets no default-role grants. Control: an agent cert signed by Q's controller C → its agent gets them")
	base := "validate/rr82/" + suffix
	r.Run(rowRole82Handoff, func() CheckOutcome { return role82(ctx, a, base+"/handoff", false) })
	r.Run(rowRole82Foreign, func() CheckOutcome { return role82(ctx, a, base+"/foreign", true) })
}

// role82 is role_recognition_counts_only_signed_certs's rig with every cert
// signed: Q trusted, Q's controller cert for C, identity_required. The
// control, an agent of C recognized, runs first in both rows.
func role82(ctx context.Context, a *PeerClient, base string, foreign bool) CheckOutcome {
	q := newQD11(ctx, a, base)
	ks, err := q.keys(4)
	if err != nil {
		return fixtureFail(err)
	}
	m, c, n, x := ks[0], ks[1], ks[2], ks[3]
	idClient := identitysdk.NewClient(a)
	st, qRes, err := idClient.CreateQuorum(ctx, ids(m), 1, "rr82-"+base)
	if err != nil || st != 200 {
		return fixtureFail(fmt.Errorf("create_quorum: status=%d err=%v", st, err))
	}
	certC, err := mintAndSignControllerCert(ctx, a, idClient, qRes.QuorumID, c.identity.ContentHash, one(m))
	if err != nil {
		return fixtureFail(err)
	}
	cfg := types.IdentityConfigureRequestData{TrustsQuorum: qRes.QuorumID, ControllerGrants: []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"*"}},
		Resources:  types.CapabilityScope{Include: []string{"*"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
	}}}
	if st, _, err := idClient.Configure(ctx, cfg); err != nil || st != 200 {
		return fixtureFail(fmt.Errorf("configure: status=%d err=%v", st, err))
	}
	ctxName, roleName := base+"/role", "guest"
	guest := []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"shared/" + ctxName + "/*"}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
	}}
	if st, _, err := rolesdk.NewClient(a).Define(ctx, ctxName, roleName, guest, nil); err != nil || st != 200 {
		return fixtureFail(fmt.Errorf("role:define: status=%d err=%v", st, err))
	}
	pol, err := types.RoleInitialGrantPolicyData{UnknownPeer: types.InitialGrantModeRecognizeOnAttest,
		DefaultRole: roleName, DefaultContext: ctxName, IdentityRequired: true}.ToEntity()
	if err != nil {
		return fixtureFail(err)
	}
	if _, err := a.TreePut(ctx, role.InitialGrantPolicyPath(), pol); err != nil {
		return fixtureFail(fmt.Errorf("bind policy: %w", err))
	}
	agentProps, err := types.EncodeProperties(types.IdentityCertProperties{Kind: types.KindIdentityCert, Function: types.FunctionAgent, Mode: types.ModeInternal})
	if err != nil {
		return fixtureFail(err)
	}
	// agentOf stages a fresh agent keypair and an agent cert from signer,
	// signed by signer.
	agentOf := func(signer multiSigSigner) (crypto.Keypair, error) {
		kp, err := crypto.Generate()
		if err != nil {
			return crypto.Keypair{}, err
		}
		id, err := kp.IdentityEntity()
		if err != nil {
			return crypto.Keypair{}, err
		}
		if _, err := a.TreePut(ctx, base+"/"+q.tag("agent"), id); err != nil {
			return crypto.Keypair{}, err
		}
		st, res, err := idClient.CreateAttestation(ctx, types.AttestationData{Attesting: signer.identity.ContentHash, Attested: id.ContentHash, Properties: agentProps}, carry(signer)...)
		if err != nil || !fixtureCreated(st, res.AttestationHash) {
			return crypto.Keypair{}, fmt.Errorf("create agent cert: status=%d err=%v", st, err)
		}
		return kp, nil
	}
	recognized := func(kp crypto.Keypair) (string, bool, error) {
		skip, msg, isGuest, _ := qrevRecognition(ctx, a, kp, guest)
		if msg != "" {
			return "", false, fmt.Errorf("%s", msg)
		}
		return skip, isGuest, nil
	}

	ac, err := agentOf(c)
	if err != nil {
		return fixtureFail(err)
	}
	skip, got, err := recognized(ac)
	if err != nil {
		return fixtureFail(err)
	}
	if skip != "" {
		return SkipCheck(skip)
	}
	if !got {
		return FailCheck("control: an agent cert signed by the trusted quorum's controller C did not recognize its agent, so what follows proves nothing")
	}

	if foreign {
		st, other, err := idClient.CreateQuorum(ctx, ids(n), 1, "rr82-other-"+base)
		if err != nil || st != 200 {
			return fixtureFail(fmt.Errorf("create_quorum Q′: status=%d err=%v", st, err))
		}
		if _, err := mintAndSignControllerCert(ctx, a, idClient, other.QuorumID, x.identity.ContentHash, one(n)); err != nil {
			return fixtureFail(err)
		}
		ax, err := agentOf(x)
		if err != nil {
			return fixtureFail(err)
		}
		if _, got, err := recognized(ax); err != nil {
			return fixtureFail(err)
		} else if got {
			return FailCheck("an agent cert whose chain ends at Q′, a quorum this peer neither trusts nor holds a contacts entry for, recognized its agent: recognition must end at trusts_quorum or an entry's quorum (repair set §7.14 item 5)")
		}
		return PassCheck("an agent of Q's controller is recognized; one whose chain ends at an untrusted, unentered quorum is not")
	}

	cctx, cancel := context.WithTimeout(ctx, vo77CreateLimit)
	st, _, err = idClient.CreateAttestation(cctx, r81Handoff(c, n, certC), carry(c, n)...)
	cancel()
	if err != nil || st != 200 {
		return fixtureFail(fmt.Errorf("create_attestation of C's handoff to N: status=%d err=%v", st, err))
	}
	an, err := agentOf(n)
	if err != nil {
		return fixtureFail(err)
	}
	if _, got, err := recognized(an); err != nil {
		return fixtureFail(err)
	} else if !got {
		return FailCheck("after C's handoff of its controller cert to N, an agent cert signed by N did not recognize its agent: ROLE walked its own controller-cert lookup, not identity_verify_cert, and a handoff's key holds no identity-cert (repair set §7.14 item 5)")
	}
	return PassCheck("an agent of C is recognized; after C's handoff to N, an agent of N is recognized too")
}

// qr82Resolver is §7.12 amended's resolver line on identity_r81's rig, where
// the reader trusts Q, so Q's recovery of the handoff answers to its anchor
// (item 55); in QUORUM's rig the reader holds no anchor for the identity and
// refuses the recovery. G = [Q] is identity-resolved. A seat that revives C
// holds two heads, and the resolver's tie-break (the lowest content_hash)
// picks C or M by the hashes, so this row catches the revival only on that
// coin; identity_r82_a_recovery_of_the_handoff_revives_nothing always does.
func qr82Resolver(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	g, qd, err := r80Rig(ctx, a, base)
	if err != nil {
		return fixtureFail(err)
	}
	defer g.leaveLive()
	ks, err := qd.keys(2)
	if err != nil {
		return fixtureFail(err)
	}
	n, m := ks[0], ks[1]
	hh, _, _, o := r82Handed(ctx, a, g, n)
	if o != nil {
		return *o
	}
	gID, gPath, err := qd.quorum([]hash.Hash{g.id.q}, 1, types.SignerResolutionIdentityResolved)
	if err != nil {
		return fixtureFail(err)
	}
	if o := qd.check(gID, gPath, "control: after C's handoff to N", "",
		qd11Expect{"N's statement", one(n), true}, qd11Expect{"C's statement", one(g.id.c), false}); o != nil {
		return *o
	}
	if _, err := r80Arrive(ctx, a, r82Recovery(g.id.q, hh, n.identity.ContentHash, m), g.id.m); err != nil {
		return fixtureFail(fmt.Errorf("Q's recovery of H to M: %w", err))
	}
	if o := qd.check(gID, gPath, "after Q's recovery of C's handoff to M", "a recovery of the handoff ends its road and revives nothing, so the holders of controller under Q are M's alone (repair set §7.12 rule 1 amended, §7.14 item 1)",
		qd11Expect{"M's statement", one(m), true}, qd11Expect{"N's statement", one(n), false}, qd11Expect{"C's statement", one(g.id.c), false}); o != nil {
		return *o
	}
	return PassCheck("identity-resolved G = [Q]: after C's handoff to N, N's statement is G's; after Q's recovery of the handoff to M, M's is, and neither N's nor C's")
}
