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

// IDENTITY repair set §7.10 and §7.11 (arch ROUTING-2026-11-09-c §3, §5; cut
// F F-5): a controller cap's lifetime is its controller's. It is minted only
// for a live controller of this peer's anchor, on every road; it ends no
// later than the cert it was issued for; and a recovery that supersedes the
// key ends it. Then step 4a's placement as 3.13 folded it: the tier path
// decides, a binding elsewhere does not place a statement, then its mode.
//
// The rig is identity_r79's: P is the harness's self-delegated link, each row
// rewrites peer-config and ends on a live record under a fresh P, and a cap
// is judged by its controller PRESENTING it: admitted (200) or refused (403).

const (
	rowR80Anchor    = "identity_r80_a_controller_cert_under_another_quorum_arriving_by_sync_mints_no_cap"
	rowR80Expiry    = "identity_r80_a_controller_cap_ends_no_later_than_its_cert"
	rowR80Recovery  = "identity_r80_a_recovery_ends_the_superseded_keys_cap"
	rowR80Placement = "identity_r80_step_4a_a_public_cert_bound_only_off_tier_is_placed_by_its_mode"
)

func addIdentityCapLifetimeRows(r *CheckRunner, ctx context.Context, a *PeerClient, suffix string) {
	r.Declare(rowR80Anchor, "EXTENSION-IDENTITY §3.2 resolve_controller_for_grants, §6.3 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.11 rule 1 (ruled 2026-11-06) — the peer is configured under P trusting Q, and holds a second quorum Q′ (create_quorum). Q′'s public controller cert for C′, signed by Q′'s member, arrives by system/tree:merge and stays bound (it verifies over its own quorum) → no local peer→controller cap is minted for C′. Control: Q's controller cert for C arriving the same way → C's cap is minted. A controller cap is this peer's grant to a live controller of its own anchor, not of any quorum it holds")
	r.Declare(rowR80Expiry, "EXTENSION-IDENTITY §6.0a, §6.3 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.10 (ruled 2026-11-09) — Q's controller cert for C carries expires_at T, earlier than P's; a configure under P mints K → K's expires_at is no later than T, and C presenting K is admitted 200. Renewal control: Q's second cert for C, expiring at T2 > T, is created locally → the cap then at C's slot, K′, is not K, carries an expires_at later than T and no later than T2, and is admitted 200. The refusal of K after T is ENTITY-CORE-PROTOCOL §5.5's, past the verifier's declared skew (up to 300 s), and is not waited for here")
	r.Declare(rowR80Recovery, "EXTENSION-IDENTITY §6.3, §6.4 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.11 rules 1 and 2 (ruled 2026-11-06) — configured under P trusting Q, Q's public controller cert for the handle C arrives by system/tree:merge and mints K_C (admitted 200). Q's identity-rotation-recovery of that cert to N (old_handle C, signed by Q's member) arrives the same way and stays bound → C presenting K_C is refused 403, and N's cap is minted and admitted 200. A recovery is the claim that the superseded key is compromised")
	r.Declare(rowR80Placement, "EXTENSION-IDENTITY §3.6 step 4a identity_is_under_public, §9.2 (3.13) — four-key, at the identity's agent: the peer trusts Q = [F]; Q certifies controller c (internal), c certifies identifier i (internal). M, a mode public agent cert for m signed by c, is bound by system/tree:put only at a path outside system/identity/, never at either tier path, with c's signature at its pointer; then B, an internal cert m signs for n, is created → 400 attestation_not_verified: M is placed by its mode, so §9.2 refuses it as B's link. Control: the same with M signed by i → B 200. A reading that took the first binding found would place M off public/ and admit B")

	base := "validate/r80/" + suffix
	r.Run(rowR80Anchor, func() CheckOutcome { return r80Anchor(ctx, a, base+"/anchor") })
	r.Run(rowR80Expiry, func() CheckOutcome { return r80Expiry(ctx, a, base+"/expiry") })
	r.Run(rowR80Recovery, func() CheckOutcome { return r80Recovery(ctx, a, base+"/recovery") })
	r.Run(rowR80Placement, func() CheckOutcome { return r80Placement(ctx, a, base+"/placement") })
}

// r80Rig is a gc79Rig with no controller cert yet: the row decides which
// certs the peer holds and how they reach it.
func r80Rig(ctx context.Context, a *PeerClient, base string) (*gc79Rig, *qd11, error) {
	qd := newQD11(ctx, a, base)
	id, err := cr76NewQuorum(ctx, a, qd, "q")
	if err != nil {
		return nil, nil, err
	}
	target := base + "/" + qd.tag("target")
	if _, err := a.TreePut(ctx, target, id.m.identity); err != nil {
		return nil, nil, fmt.Errorf("stage the target: %w", err)
	}
	return &gc79Rig{a: a, base: base, id: id, target: target, grants: cr76ControllerGrants(base)}, qd, nil
}

// as is the rig with its presenting controller replaced by k.
func (g *gc79Rig) as(k multiSigSigner) *gc79Rig {
	h := *g
	h.id.c = k
	return &h
}

// heldBy is the cap now at controller's slot, as it holds it.
func (g *gc79Rig) heldBy(ctx context.Context, controller multiSigSigner) (gc79Held, error) {
	return g.as(controller).held(ctx)
}

// configureEmpty configures under a fresh P trusting Q with no controller
// cert held, so no cap is minted, and the row's arrivals are what mint.
func (g *gc79Rig) configureEmpty() error {
	p, err := cr76MintCaller(g.a, g.base)
	if err != nil {
		return err
	}
	st, code, cfg, err := cr76Configure(g.a, p, types.IdentityConfigureRequestData{TrustsQuorum: g.id.q, ControllerGrants: g.grants})
	if err != nil {
		return err
	}
	if st != 200 || len(cfg.LocalPeerToControllerCaps) != 0 {
		return fmt.Errorf("a configure trusting Q before any controller cert answered %d %q with %d caps; want 200 and none", st, code, len(cfg.LocalPeerToControllerCaps))
	}
	return nil
}

// r80Arrive sends att, signed by signer, to the peer by system/tree:merge at
// its public tier path — an arrival — and requires that it is still bound
// afterwards, so an arm that sees no effect is not seeing a refused statement.
func r80Arrive(ctx context.Context, a *PeerClient, att types.AttestationData, signer multiSigSigner) (hash.Hash, error) {
	ent, err := att.ToEntity()
	if err != nil {
		return hash.Hash{}, err
	}
	sig, err := signatureBy(signer, ent.ContentHash)
	if err != nil {
		return hash.Hash{}, err
	}
	bare := identity.PublicCertPath(ent.ContentHash)
	st, code, err := mergeAt(ctx, a, []mergeBinding{{peerPath(a, bare), ent}}, []entity.Entity{sig, signer.identity})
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

func r80ControllerCert(q hash.Hash, c multiSigSigner, exp *uint64) types.AttestationData {
	props, _ := types.EncodeProperties(types.IdentityCertProperties{
		Kind: types.KindIdentityCert, Function: types.FunctionController, Mode: types.ModePublic})
	return types.AttestationData{Attesting: q, Attested: c.identity.ContentHash, Properties: props, ExpiresAt: exp}
}

func r80Anchor(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	g, qd, err := r80Rig(ctx, a, base)
	if err != nil {
		return fixtureFail(err)
	}
	defer g.leaveLive()
	other, err := cr76NewQuorum(ctx, a, qd, "other")
	if err != nil {
		return fixtureFail(err)
	}
	if err := g.configureEmpty(); err != nil {
		return fixtureFail(err)
	}
	if _, err := r80Arrive(ctx, a, r80ControllerCert(other.q, other.c, nil), other.m); err != nil {
		return fixtureFail(fmt.Errorf("Q′'s controller cert for C′: %w", err))
	}
	minted, err := cr76WaitCap(ctx, a, other.c.identity.ContentHash, 2*time.Second)
	if err != nil {
		return fixtureFail(err)
	}
	if minted {
		return FailCheck("a controller cert under Q′, a quorum this peer holds but does not trust, arrived by tree:merge and minted C′ this peer's local peer→controller cap: the arrival mint asked whether attesting is A quorum, not whether it is trusts_quorum (§3.2 resolve_controller_for_grants; repair set §7.11 rule 1)")
	}
	if _, err := r80Arrive(ctx, a, r80ControllerCert(g.id.q, g.id.c, nil), g.id.m); err != nil {
		return fixtureFail(fmt.Errorf("Q's controller cert for C: %w", err))
	}
	minted, err = cr76WaitCap(ctx, a, g.id.c.identity.ContentHash, 2*time.Second)
	if err != nil {
		return fixtureFail(err)
	}
	if !minted {
		return FailCheck("control: Q's controller cert for C arrived by tree:merge and minted no cap: the arrival road runs no cap effect, so the Q′ arm measured nothing (§6.3 phase 2)")
	}
	return PassCheck("Q′'s controller cert for C′ arrives → no cap; control: Q's for C → C's cap is minted")
}

func r80Expiry(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	g, _, err := r80Rig(ctx, a, base)
	if err != nil {
		return fixtureFail(err)
	}
	defer g.leaveLive()
	idc := identitysdk.NewClient(a)
	create := func(exp uint64) error {
		cctx, cancel := context.WithTimeout(ctx, vo77CreateLimit)
		defer cancel()
		st, _, err := idc.CreateAttestation(cctx, r80ControllerCert(g.id.q, g.id.c, &exp), carry(g.id.m)...)
		if err != nil || st != 200 {
			return fmt.Errorf("create Q's controller cert for C expiring at %d: status=%d err=%v", exp, st, err)
		}
		return nil
	}
	expiry := func(h gc79Held) (*uint64, error) {
		cd, err := types.CapabilityTokenDataFromEntity(h.cap)
		return cd.ExpiresAt, err
	}
	show := func(e *uint64) string {
		if e == nil {
			return "none"
		}
		return fmt.Sprint(*e)
	}
	p, err := g.caller()
	if err != nil {
		return fixtureFail(err)
	}
	// T is before P's expiry, so a cap bounded by P alone is told apart.
	T := uint64(time.Now().UnixMilli()) + 60*1000
	if p.exp != 0 && p.exp <= T+60*1000 {
		return fixtureFail(fmt.Errorf("P expires at %d, too close to the cert's %d to tell the two bounds apart", p.exp, T))
	}
	if err := create(T); err != nil {
		return fixtureFail(err)
	}
	k, err := g.configure(ctx, p, "P")
	if err != nil {
		return fixtureFail(err)
	}
	kExp, err := expiry(k)
	if err != nil {
		return fixtureFail(err)
	}
	if kExp == nil || *kExp > T {
		return FailCheck(fmt.Sprintf("C's controller cap carries expires_at %s, later than its cert's %d: the cap outlives the identity's own statement of when C's authority ends (repair set §7.10)", show(kExp), T))
	}
	if fault, err := g.expect(ctx, []gc79Want{{"K", k, 200, "control: before the cert's expiry"}}); err != nil {
		return fixtureFail(err)
	} else if fault != "" {
		return FailCheck(fault)
	}
	T2 := T + 60*1000
	if err := create(T2); err != nil {
		return fixtureFail(fmt.Errorf("renewal: %w", err))
	}
	if err := g.settleSlot(ctx, k.cap.ContentHash); err != nil {
		return fixtureFail(err)
	}
	kp, err := g.held(ctx)
	if err != nil {
		return fixtureFail(err)
	}
	if kp.cap.ContentHash == k.cap.ContentHash {
		return FailCheck("renewal control: Q's second cert for C, expiring after T, was created and C's slot still holds K: a renewal must issue a cap to the later expiry, or the bound locks C out at T (repair set §7.10; §6 names a local create among process_attestation's roads)")
	}
	kpExp, err := expiry(kp)
	if err != nil {
		return fixtureFail(err)
	}
	if kpExp == nil || *kpExp <= T || *kpExp > T2 {
		return FailCheck(fmt.Sprintf("renewal control: K′ carries expires_at %s; want later than the first cert's %d and no later than the renewal's %d (repair set §7.10: the latest of the controller's live certs bounds it)", show(kpExp), T, T2))
	}
	if fault, err := g.expect(ctx, []gc79Want{{"K′ (issued for the renewal)", kp, 200, "renewal control"}}); err != nil {
		return fixtureFail(err)
	} else if fault != "" {
		return FailCheck(fault)
	}
	return PassCheck(fmt.Sprintf("K's expires_at %d ≤ the cert's %d, K 200; the renewal's K′ expires_at %d in (T, T2], K′ 200", *kExp, T, *kpExp))
}

// settleSlot waits up to 2 s for C's slot to hold a cap other than was: a
// seat may run a local create's effects after it answers.
func (g *gc79Rig) settleSlot(ctx context.Context, was hash.Hash) error {
	deadline := time.Now().Add(2 * time.Second)
	for {
		capEnt, _, err := cr76ReadCap(ctx, g.a, g.id.c.identity.ContentHash)
		if err != nil {
			return err
		}
		if capEnt.ContentHash != was || time.Now().After(deadline) {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func r80Recovery(ctx context.Context, a *PeerClient, base string) CheckOutcome {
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
	if err := g.configureEmpty(); err != nil {
		return fixtureFail(err)
	}
	cert, err := r80Arrive(ctx, a, r80ControllerCert(g.id.q, g.id.c, nil), g.id.m)
	if err != nil {
		return fixtureFail(fmt.Errorf("Q's controller cert for C: %w", err))
	}
	if minted, err := cr76WaitCap(ctx, a, g.id.c.identity.ContentHash, 2*time.Second); err != nil {
		return fixtureFail(err)
	} else if !minted {
		return FailCheck("control: Q's controller cert for C arrived by tree:merge and minted no cap (§6.3 phase 2), so the recovery has no cap to end")
	}
	kc, err := g.held(ctx)
	if err != nil {
		return fixtureFail(err)
	}
	if fault, err := g.expect(ctx, []gc79Want{{"K_C", kc, 200, "control: before the recovery"}}); err != nil {
		return fixtureFail(err)
	} else if fault != "" {
		return FailCheck(fault)
	}
	old := g.id.c.identity.ContentHash
	props, err := types.EncodeProperties(types.IdentityRotationRecoveryProperties{
		Kind: types.KindIdentityRotationRecovery, TargetCert: cert, OldHandle: &old})
	if err != nil {
		return fixtureFail(err)
	}
	if _, err := r80Arrive(ctx, a, types.AttestationData{Attesting: g.id.q, Attested: n.identity.ContentHash, Properties: props}, g.id.m); err != nil {
		return fixtureFail(fmt.Errorf("Q's recovery of C to N: %w", err))
	}
	if fault, err := g.expect(ctx, []gc79Want{{"K_C (the superseded key's)", kc, 403, "a recovery ends every cap this peer granted the superseded key (repair set §7.11 rule 2)"}}); err != nil {
		return fixtureFail(err)
	} else if fault != "" {
		return FailCheck(fault)
	}
	if minted, err := cr76WaitCap(ctx, a, n.identity.ContentHash, 2*time.Second); err != nil {
		return fixtureFail(err)
	} else if !minted {
		return FailCheck("Q's recovery of C to N was accepted and minted N no local peer→controller cap: the mint set is phase 2's, a recovery of the anchor's controller included (repair set §7.11 rule 1)")
	}
	kn, err := g.heldBy(ctx, n)
	if err != nil {
		return fixtureFail(err)
	}
	if fault, err := g.as(n).expect(ctx, []gc79Want{{"K_N (the recovered key's)", kn, 200, "the recovery confers the function on N (§7.11 rule 1)"}}); err != nil {
		return fixtureFail(err)
	} else if fault != "" {
		return FailCheck(fault)
	}
	return PassCheck("K_C 200; Q's recovery of C to N arrives → K_C 403, and N's cap is minted and 200")
}

// r80Placement is identity_r77_step_4a's rig with M bound off-tier: M is put
// at a path outside system/identity/, so the only binding a reader finds for
// it places it nowhere, and identity_is_under_public falls to its mode.
func r80Placement(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	for _, arm := range []string{"identifier", "controller"} {
		qd := newQD11(ctx, a, base+"/"+arm)
		ks, err := qd.keys(5)
		if err != nil {
			return fixtureFail(err)
		}
		f, c, i, m, n := ks[0], ks[1], ks[2], ks[3], ks[4]
		idc := identitysdk.NewClient(a)
		st, qr, err := idc.CreateQuorum(ctx, ids(f), 1, base+"/"+arm+"/q")
		if err != nil || st != 200 {
			return fixtureFail(fmt.Errorf("create_quorum: status=%d err=%v", st, err))
		}
		if st, _, err := idc.Configure(ctx, types.IdentityConfigureRequestData{TrustsQuorum: qr.QuorumID}); err != nil || st != 200 {
			return fixtureFail(fmt.Errorf("configure trusts_quorum = Q: status=%d err=%v", st, err))
		}
		cert := func(attesting hash.Hash, attested multiSigSigner, function, mode string) types.AttestationData {
			props, _ := types.EncodeProperties(types.IdentityCertProperties{Kind: types.KindIdentityCert, Function: function, Mode: mode})
			return types.AttestationData{Attesting: attesting, Attested: attested.identity.ContentHash, Properties: props}
		}
		create := func(att types.AttestationData, signer multiSigSigner) (uint, error) {
			cctx, cancel := context.WithTimeout(ctx, vo77CreateLimit)
			defer cancel()
			st, _, err := idc.CreateAttestation(cctx, att, carry(signer)...)
			return st, err
		}
		if st, err := create(cert(qr.QuorumID, c, types.FunctionController, types.ModeInternal), f); err != nil || st != 200 {
			return fixtureFail(fmt.Errorf("Q's internal controller cert for c: status=%d err=%v", st, err))
		}
		if st, err := create(cert(c.identity.ContentHash, i, types.FunctionIdentifier, types.ModeInternal), c); err != nil || st != 200 {
			return fixtureFail(fmt.Errorf("c's identifier cert for i: status=%d err=%v", st, err))
		}
		signer := i
		if arm == "controller" {
			signer = c
		}
		mEnt, err := cert(signer.identity.ContentHash, m, types.FunctionAgent, types.ModePublic).ToEntity()
		if err != nil {
			return fixtureFail(err)
		}
		if _, err := a.TreePut(ctx, base+"/"+arm+"/"+qd.tag("offtier"), mEnt); err != nil {
			return fixtureFail(fmt.Errorf("put M off-tier: %w", err))
		}
		if err := signAttestationKofN(ctx, a, mEnt.ContentHash, one(signer)); err != nil {
			return fixtureFail(fmt.Errorf("sign M: %w", err))
		}
		for _, tier := range []string{identity.PublicCertPath(mEnt.ContentHash), identity.InternalCertPath(mEnt.ContentHash)} {
			if ok, err := capBoundAt(ctx, a, tier); err != nil {
				return fixtureFail(err)
			} else if ok {
				return fixtureFail(fmt.Errorf("M is bound at its tier path %s: the row places M off-tier only", tier))
			}
		}
		stB, err := create(cert(m.identity.ContentHash, n, types.FunctionAgent, types.ModeInternal), m)
		if err != nil {
			return fixtureFail(fmt.Errorf("create B: %w", err))
		}
		switch arm {
		case "identifier":
			if stB != 200 {
				return FailCheck(fmt.Sprintf("control: B, an internal cert below M (signed by the identifier i, bound off-tier), answered %d; want 200, so a refusal in the other arm is attributable to step 4a and not to M's binding", stB))
			}
		case "controller":
			if stB == 200 {
				return FailCheck("B, below M — a mode public statement signed by the confined internal controller c, bound only outside system/identity/ — answered 200: M was not placed by its mode. A binding at another path does not place a statement (§3.6 identity_is_under_public, step 4a)")
			}
			if stB != 400 {
				return FailCheck(fmt.Sprintf("B below the off-tier confined link M answered %d; want 400 attestation_not_verified", stB))
			}
		}
	}
	return PassCheck("M off-tier signed by i → B 200; M off-tier signed by c → B 400 attestation_not_verified")
}
