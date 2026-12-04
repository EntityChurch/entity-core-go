package validate

import (
	"context"
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/identity"
	identitysdk "go.entitychurch.org/entity-core-go/ext/identity/sdk"
)

// IDENTITY repair set §7.12 (arch ROUTING-2026-11-10-a §2, §4; cut G G-5): a
// handoff moves the function. The holders of controller under a quorum are
// the heads of its rotation roads, and every reader of "who holds controller
// under Q now" reads that set. Before cut G every seat looked up Q's own
// statements only, and a handoff's attesting is the old key, so after a
// graceful roll the new key held no cap and the old key kept its cap.
//
// The rig is identity_r80's: configured under P trusting Q with no controller
// cert, Q's public controller cert for C arrives by system/tree:merge and
// mints K_C; H is C's handoff of that cert to N, signed by C and by N. A cap
// is judged by its controller PRESENTING it: admitted (200) or refused (403).
// The resolver row is QUORUM's (addQuorumHandoffRows), where its consumers
// are.

const (
	rowR81Synced     = "identity_r81_a_handoff_arriving_by_sync_moves_the_controller_cap"
	rowR81Local      = "identity_r81_a_handoff_created_locally_moves_the_controller_cap"
	rowR81Configure  = "identity_r81_configure_after_a_handoff_mints_for_the_new_key_only"
	rowR81Contact    = "identity_r81_a_handoff_under_another_quorum_mints_and_marks_nothing"
	rowR81Recovery   = "identity_r81_a_recovery_after_a_handoff_ends_the_new_keys_cap"
	rowR81StillHolds = "identity_r81_a_key_holding_by_a_second_cert_keeps_its_cap_across_a_handoff"

	rowQR81Resolver = "identity_resolved_a_handoff_moves_the_resolved_controller"
)

func addIdentityHandoffRows(r *CheckRunner, ctx context.Context, a *PeerClient, suffix string) {
	r.Declare(rowR81Synced, "EXTENSION-IDENTITY §4.3, §6.3 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.12 (ruled 2026-11-10) rules 1 and 3 — configured under P trusting Q, Q's public controller cert C for key C arrives by system/tree:merge and mints K_C (admitted 200). H, C's identity-rotation-handoff of that cert to N (signed by C and N), arrives the same way and stays bound → C presenting K_C is refused 403, and N's cap is minted and admitted 200. A handoff moves the function: one key stops holding it and one starts")
	r.Declare(rowR81Local, "EXTENSION-IDENTITY §4.3, §6.3 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.12 (ruled 2026-11-10) rule 3 with §7.13 item 1 — as identity_r81_a_handoff_arriving_by_sync, with H created by system/identity:create_attestation at this peer (both signatures carried) → K_C 403, and N's cap minted and 200")
	r.Declare(rowR81Configure, "EXTENSION-IDENTITY §4.3, §6.3 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.12 (ruled 2026-11-10) rule 2 (§6.0a phase 2) — Q's cert for C and H arrive by system/tree:merge; then a configure under a fresh P → one controller cap, bound at N's slot; none at C's slot is among those it reports")
	r.Declare(rowR81Contact, "EXTENSION-IDENTITY §4.3, §6.3 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.12 (ruled 2026-11-10) control, with §7.11 amended (judged under this peer's anchor) — configured under P trusting Q, holding K_C. Q′, a second quorum this peer holds, certifies the same key C (its public controller cert, signed by Q′'s member), and C's handoff of THAT cert to X arrives by system/tree:merge → no cap is minted for X, and K_C stays admitted 200")
	r.Declare(rowR81Recovery, "EXTENSION-IDENTITY §4.3, §6.3 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.12 (ruled 2026-11-10) control, with §3.6 identity_is_ended and §7.11 rule 2 amended — after identity_r81_a_handoff_arriving_by_sync's H, Q's identity-rotation-recovery of C's cert to M (old_handle C) arrives by system/tree:merge → N presenting K_N is refused 403, and M's cap is minted and admitted 200. A recovery ends its target and every road descending from it")
	r.Declare(rowR81StillHolds, "EXTENSION-IDENTITY §4.3, §6.3 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.12 (ruled 2026-11-10) control, with §7.11 rule 2 amended — Q's two public controller certs for C (one with an expires_at, so the two differ) arrive by system/tree:merge; H hands off the first to N → C presenting K_C is admitted 200, and N's cap is minted and 200. A key that still holds controller by another holder statement keeps its cap")

	base := "validate/r81/" + suffix
	r.Run(rowR81Synced, func() CheckOutcome { return r81Synced(ctx, a, base+"/synced") })
	r.Run(rowR81Local, func() CheckOutcome { return r81Local(ctx, a, base+"/local") })
	r.Run(rowR81Configure, func() CheckOutcome { return r81Configure(ctx, a, base+"/configure") })
	r.Run(rowR81Contact, func() CheckOutcome { return r81Contact(ctx, a, base+"/contact") })
	r.Run(rowR81Recovery, func() CheckOutcome { return r81Recovery(ctx, a, base+"/recovery") })
	r.Run(rowR81StillHolds, func() CheckOutcome { return r81StillHolds(ctx, a, base+"/holds") })
}

// r81ArriveSigned is r80Arrive with every signer's signature carried: a
// handoff needs both of its keys' (§4.3).
func r81ArriveSigned(ctx context.Context, a *PeerClient, att types.AttestationData, signers ...multiSigSigner) (hash.Hash, error) {
	ent, err := att.ToEntity()
	if err != nil {
		return hash.Hash{}, err
	}
	var extras []entity.Entity
	for _, s := range signers {
		sig, err := signatureBy(s, ent.ContentHash)
		if err != nil {
			return hash.Hash{}, err
		}
		extras = append(extras, sig, s.identity)
	}
	bare := identity.PublicCertPath(ent.ContentHash)
	st, code, err := mergeAt(ctx, a, []mergeBinding{{peerPath(a, bare), ent}}, extras)
	if err != nil {
		return hash.Hash{}, err
	}
	if st != 200 {
		return hash.Hash{}, fmt.Errorf("the statement arriving by tree:merge answered %d %q; want 200", st, code)
	}
	if ok, err := capBoundAt(ctx, a, bare); err != nil {
		return hash.Hash{}, err
	} else if !ok {
		return hash.Hash{}, fmt.Errorf("the arriving statement was unbound at %s: it did not verify, so the row cannot observe its effect", bare)
	}
	return ent.ContentHash, nil
}

func r81Handoff(from, to multiSigSigner, target hash.Hash) types.AttestationData {
	props, _ := types.EncodeProperties(types.IdentityRotationHandoffProperties{Kind: types.KindIdentityRotationHandoff, TargetCert: target})
	return types.AttestationData{Attesting: from.identity.ContentHash, Attested: to.identity.ContentHash, Properties: props}
}

// r81Start configures empty, lands Q's cert for C by merge and requires K_C
// admitted. Returns the cert and K_C.
func r81Start(ctx context.Context, a *PeerClient, g *gc79Rig) (hash.Hash, gc79Held, *CheckOutcome) {
	if err := g.configureEmpty(); err != nil {
		o := fixtureFail(err)
		return hash.Hash{}, gc79Held{}, &o
	}
	cert, err := r80Arrive(ctx, a, r80ControllerCert(g.id.q, g.id.c, nil), g.id.m)
	if err != nil {
		o := fixtureFail(fmt.Errorf("Q's controller cert for C: %w", err))
		return hash.Hash{}, gc79Held{}, &o
	}
	kc, o := r81Minted(ctx, a, g, g.id.c, "control: Q's controller cert for C arrived by tree:merge and minted no cap (§6.3 phase 2), so the handoff has no cap to move")
	return cert, kc, o
}

// r81Minted waits for k's cap and requires it admitted when k presents it.
func r81Minted(ctx context.Context, a *PeerClient, g *gc79Rig, k multiSigSigner, missing string) (gc79Held, *CheckOutcome) {
	if minted, err := cr76WaitCap(ctx, a, k.identity.ContentHash, 2*time.Second); err != nil {
		o := fixtureFail(err)
		return gc79Held{}, &o
	} else if !minted {
		o := FailCheck(missing)
		return gc79Held{}, &o
	}
	h, err := g.heldBy(ctx, k)
	if err != nil {
		o := fixtureFail(err)
		return gc79Held{}, &o
	}
	if fault, err := g.as(k).expect(ctx, []gc79Want{{"its cap", h, 200, "a minted controller cap is admitted"}}); err != nil {
		o := fixtureFail(err)
		return gc79Held{}, &o
	} else if fault != "" {
		o := FailCheck(fault)
		return gc79Held{}, &o
	}
	return h, nil
}

// r81Moved: K_C refused, N's cap minted and admitted.
func r81Moved(ctx context.Context, a *PeerClient, g *gc79Rig, kc gc79Held, n multiSigSigner, road string) *CheckOutcome {
	if fault, err := g.expect(ctx, []gc79Want{{"K_C (the rotated-out key's)", kc, 403, "a handoff moves the function: the rotated-out key's caps are marked (repair set §7.12 rule 3)"}}); err != nil {
		o := fixtureFail(err)
		return &o
	} else if fault != "" {
		o := FailCheck(fault + " (" + road + ")")
		return &o
	}
	if _, o := r81Minted(ctx, a, g, n, "C's handoff of the anchor's controller cert to N was accepted ("+road+") and minted N no local peer→controller cap: a handoff's new key is a holder of controller under trusts_quorum (repair set §7.12 rules 1 and 3)"); o != nil {
		return o
	}
	return nil
}

func r81Synced(ctx context.Context, a *PeerClient, base string) CheckOutcome {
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
		return *o
	}
	return PassCheck("K_C 200; C's handoff to N arrives → K_C 403, and N's cap is minted and 200")
}

func r81Local(ctx context.Context, a *PeerClient, base string) CheckOutcome {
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
	cctx, cancel := context.WithTimeout(ctx, vo77CreateLimit)
	st, _, err := identitysdk.NewClient(a).CreateAttestation(cctx, r81Handoff(g.id.c, n, cert), carry(g.id.c, n)...)
	cancel()
	if err != nil || st != 200 {
		return fixtureFail(fmt.Errorf("create_attestation of C's handoff to N: status=%d err=%v", st, err))
	}
	if o := r81Moved(ctx, a, g, kc, n, "created locally"); o != nil {
		return *o
	}
	return PassCheck("K_C 200; C's handoff to N created locally → K_C 403, and N's cap is minted and 200")
}

func r81Configure(ctx context.Context, a *PeerClient, base string) CheckOutcome {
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
	cert, _, o := r81Start(ctx, a, g)
	if o != nil {
		return *o
	}
	if _, err := r81ArriveSigned(ctx, a, r81Handoff(g.id.c, n, cert), g.id.c, n); err != nil {
		return fixtureFail(fmt.Errorf("C's handoff to N: %w", err))
	}
	p, err := cr76MintCaller(g.a, g.base)
	if err != nil {
		return fixtureFail(err)
	}
	st, code, cfg, err := cr76Configure(g.a, p, types.IdentityConfigureRequestData{TrustsQuorum: g.id.q, ControllerGrants: g.grants})
	if err != nil {
		return fixtureFail(err)
	}
	if st != 200 {
		return fixtureFail(fmt.Errorf("the configure after the handoff answered %d %q", st, code))
	}
	slot := func(k multiSigSigner) (hash.Hash, bool) {
		ent, _, err := cr76ReadCap(ctx, a, k.identity.ContentHash)
		return ent.ContentHash, err == nil
	}
	reported := func(h hash.Hash) bool {
		for _, c := range cfg.LocalPeerToControllerCaps {
			if c == h {
				return true
			}
		}
		return false
	}
	nCap, nOK := slot(n)
	if !nOK || !reported(nCap) {
		return FailCheck(fmt.Sprintf("a configure after C's handoff to N reported %d caps and none is the cap at N's slot: §6.0a phase 2 enumerates the holders of controller, and N is the handoff's holder (repair set §7.12 rule 2)", len(cfg.LocalPeerToControllerCaps)))
	}
	if cCap, ok := slot(g.id.c); ok && reported(cCap) {
		return FailCheck("a configure after C's handoff to N minted C a cap: C is a link of N's road, not a holder (repair set §7.12 rule 1)")
	}
	if len(cfg.LocalPeerToControllerCaps) != 1 {
		return FailCheck(fmt.Sprintf("a configure after C's handoff to N reported %d caps; want N's only", len(cfg.LocalPeerToControllerCaps)))
	}
	return PassCheck("after C's handoff to N, configure mints one cap, N's")
}

func r81Contact(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	g, qd, err := r80Rig(ctx, a, base)
	if err != nil {
		return fixtureFail(err)
	}
	defer g.leaveLive()
	other, err := cr76NewQuorum(ctx, a, qd, "other")
	if err != nil {
		return fixtureFail(err)
	}
	ks, err := qd.keys(1)
	if err != nil {
		return fixtureFail(err)
	}
	x := ks[0]
	_, kc, o := r81Start(ctx, a, g)
	if o != nil {
		return *o
	}
	foreign, err := r80Arrive(ctx, a, r80ControllerCert(other.q, g.id.c, nil), other.m)
	if err != nil {
		return fixtureFail(fmt.Errorf("Q′'s controller cert for C: %w", err))
	}
	if _, err := r81ArriveSigned(ctx, a, r81Handoff(g.id.c, x, foreign), g.id.c, x); err != nil {
		return fixtureFail(fmt.Errorf("C's handoff of Q′'s cert to X: %w", err))
	}
	if minted, err := cr76WaitCap(ctx, a, x.identity.ContentHash, 2*time.Second); err != nil {
		return fixtureFail(err)
	} else if minted {
		return FailCheck("C's handoff of a cert under Q′, a quorum this peer holds but does not trust, minted X this peer's controller cap: X's road starts at Q′, not trusts_quorum (repair set §7.12 rule 3)")
	}
	if fault, err := g.expect(ctx, []gc79Want{{"K_C", kc, 200, "a handoff under another quorum ends no capability here (repair set §7.11 amended, judged under this peer's anchor)"}}); err != nil {
		return fixtureFail(err)
	} else if fault != "" {
		return FailCheck(fault)
	}
	return PassCheck("C's handoff of Q′'s cert to X → no cap for X, and K_C stays 200")
}

func r81Recovery(ctx context.Context, a *PeerClient, base string) CheckOutcome {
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
	cert, kc, o := r81Start(ctx, a, g)
	if o != nil {
		return *o
	}
	if _, err := r81ArriveSigned(ctx, a, r81Handoff(g.id.c, n, cert), g.id.c, n); err != nil {
		return fixtureFail(fmt.Errorf("C's handoff to N: %w", err))
	}
	if o := r81Moved(ctx, a, g, kc, n, "by tree:merge"); o != nil {
		// A seat without §7.12 fails here, and that is this row's fixture.
		return fixtureFail(fmt.Errorf("the handoff did not move the cap, so a recovery after it measures nothing: %s", o.message))
	}
	kn, err := g.heldBy(ctx, n)
	if err != nil {
		return fixtureFail(err)
	}
	old := g.id.c.identity.ContentHash
	props, err := types.EncodeProperties(types.IdentityRotationRecoveryProperties{
		Kind: types.KindIdentityRotationRecovery, TargetCert: cert, OldHandle: &old})
	if err != nil {
		return fixtureFail(err)
	}
	if _, err := r80Arrive(ctx, a, types.AttestationData{Attesting: g.id.q, Attested: m.identity.ContentHash, Properties: props}, g.id.m); err != nil {
		return fixtureFail(fmt.Errorf("Q's recovery of C to M: %w", err))
	}
	if fault, err := g.as(n).expect(ctx, []gc79Want{{"K_N (the handed-off-to key's)", kn, 403, "a recovery ends its target and every handoff descending from it, and their keys' caps are marked (repair set §7.11 rule 2 amended)"}}); err != nil {
		return fixtureFail(err)
	} else if fault != "" {
		return FailCheck(fault)
	}
	if _, o := r81Minted(ctx, a, g, m, "Q's recovery of C after its handoff to N was accepted and minted M no cap (repair set §7.11 rule 1)"); o != nil {
		return *o
	}
	return PassCheck("after C's handoff to N, Q's recovery of C to M → K_N 403, and M's cap is minted and 200")
}

func r81StillHolds(ctx context.Context, a *PeerClient, base string) CheckOutcome {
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
	cert, _, o := r81Start(ctx, a, g)
	if o != nil {
		return *o
	}
	far := uint64(time.Now().Add(365 * 24 * time.Hour).UnixMilli())
	if _, err := r80Arrive(ctx, a, r80ControllerCert(g.id.q, g.id.c, &far), g.id.m); err != nil {
		return fixtureFail(fmt.Errorf("Q's second controller cert for C: %w", err))
	}
	if _, err := r81ArriveSigned(ctx, a, r81Handoff(g.id.c, n, cert), g.id.c, n); err != nil {
		return fixtureFail(fmt.Errorf("C's handoff of the first cert to N: %w", err))
	}
	if _, o := r81Minted(ctx, a, g, n, "C's handoff of the anchor's controller cert to N minted N no cap (repair set §7.12 rule 3)"); o != nil {
		return *o
	}
	// The cap now at C's slot: the second cert's arrival may have re-minted.
	kc, err := g.held(ctx)
	if err != nil {
		return fixtureFail(err)
	}
	if fault, err := g.expect(ctx, []gc79Want{{"K_C", kc, 200, "C still holds controller by Q's second cert, so its cap stands across a handoff of the first (repair set §7.11 rule 2 amended)"}}); err != nil {
		return fixtureFail(err)
	} else if fault != "" {
		return FailCheck(fault)
	}
	return PassCheck("C holds by a second cert; its handoff of the first to N → K_C 200, and N's cap is minted and 200")
}

// addQuorumHandoffRows is §7.12's resolver row, in QUORUM's category: the
// identity-resolved resolver is walk_cert_chain_to_current_controller, and
// its consumers are identity-resolved quorums.
func addQuorumHandoffRows(r *CheckRunner, ctx context.Context, a *PeerClient, suffix string) {
	r.Declare(rowQR81Resolver, "EXTENSION-IDENTITY §3.6 walk_cert_chain_to_current_controller, §6.1, EXTENSION-QUORUM §4.2 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.12 rule 2 (ruled 2026-11-10) — identity-resolved G = [I], I a 1-of-1 quorum over m with its controller cert for X, signed by m. Control: before any handoff, X's statement is valid as G's and Y's is not. X's identity-rotation-handoff of that cert to Y (signed by X and Y) is created → Y's statement is valid as G's and X's is not. The resolver reads the holders of controller, and after a graceful roll that is the new key")
	r.Run(rowQR81Resolver, func() CheckOutcome { return qr81Resolver(ctx, a, "validate/qr81/"+suffix) })
}

func qr81Resolver(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	ks, err := q.keys(3)
	if err != nil {
		return fixtureFail(err)
	}
	m, x, y := ks[0], ks[1], ks[2]
	member, _, err := q.quorum(ids(m), 1, "")
	if err != nil {
		return fixtureFail(err)
	}
	idc := identitysdk.NewClient(a)
	cert, err := mintAndSignControllerCert(ctx, a, idc, member, x.identity.ContentHash, one(m))
	if err != nil {
		return fixtureFail(err)
	}
	gID, gPath, err := q.quorum([]hash.Hash{member}, 1, types.SignerResolutionIdentityResolved)
	if err != nil {
		return fixtureFail(err)
	}
	if o := q.check(gID, gPath, "control: before the handoff", "",
		qd11Expect{"X's statement", one(x), true}, qd11Expect{"Y's statement", one(y), false}); o != nil {
		return *o
	}
	cctx, cancel := context.WithTimeout(ctx, vo77CreateLimit)
	st, _, err := idc.CreateAttestation(cctx, r81Handoff(x, y, cert), carry(x, y)...)
	cancel()
	if err != nil || st != 200 {
		return fixtureFail(fmt.Errorf("create_attestation of X's handoff to Y: status=%d err=%v", st, err))
	}
	if o := q.check(gID, gPath, "after X's handoff to Y", "the identity-resolved resolver reads Q's own statements only, and a handoff's attesting is the old key (repair set §7.12 rule 2)",
		qd11Expect{"Y's statement", one(y), true}, qd11Expect{"X's statement", one(x), false}); o != nil {
		return *o
	}
	return PassCheck("before the handoff X's statement is G's; after X's handoff to Y, Y's is and X's is not")
}
