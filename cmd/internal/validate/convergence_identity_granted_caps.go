package validate

import (
	"context"
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/identity"
	identitysdk "go.entitychurch.org/entity-core-go/ext/identity/sdk"
)

// IDENTITY repair set §7.9 (arch ROUTING-2026-11-09-b §2.2; cut E E-2): a
// controller cap is ended by what it was minted under, and the peer can name
// every one it granted. Phase 4 binds each controller's cap at its slot, and a
// second configure binds over the first cap without revoking it. A cascade
// that walks the slots reaches the last cap only. The five rows are the five
// arms §7.9 names, each over the wire, each judged by the controller
// PRESENTING a cap it holds: admitted (200) or refused (403).
//
// Every row holds K1, the first record's cap, after it has left the slot:
// the controller still has its bytes and its signature (no cascade removes a
// signature, §6.4 v3.11), so a cap the peer forgot is still a cap it granted.
//
// The rig is identity_r76's: P is the harness's self-delegated link,
// narrowed, and the link a record is minted under; two links are two P's.
// Every row rewrites peer-config and ends on a live record under a fresh P.
//
// Then step 4a at a link (§7.7 rule 2, ruled on py A-PY-09a-2): §9.2 is part
// of identity_verify_cert, so a walked link is asked it too.

const (
	rowGC79Escape     = "identity_r79_revoking_a_replaced_records_link_ends_the_cap_it_minted"
	rowGC79SixFour    = "identity_r79_revoking_a_controller_ends_every_cap_granted_to_it"
	rowGC79Lockout    = "identity_r79_a_controller_whose_cap_was_ended_is_granted_a_new_one"
	rowGC79OverRevoke = "identity_r79_revoking_a_later_records_link_leaves_an_earlier_records_cap"
	rowGC79SelfRooted = "identity_r79_a_controller_configuring_under_its_own_cap_keeps_both"
	rowGC774aLink     = "identity_r77_step_4a_a_confined_public_link_does_not_authorize_the_cert_below_it"
)

func addIdentityGrantedCapsRows(r *CheckRunner, ctx context.Context, a *PeerClient, suffix string) {
	r.Declare(rowGC79Escape, "EXTENSION-IDENTITY §6.0a, §6.3, §6.4 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.9 (ruled 2026-11-09) rules 1 and 2 — the measured escape: Q's controller cert for C is live; P1 (no expires_at where the handshake token has none) configures, minting K1; P2 configures, minting K1′ bound over K1 at C's slot; P1 is revoked → C presenting K1 is refused 403, and presenting K1′ is admitted 200. The bound record is P2's: a cascade that reads only the current record, or only the slots, misses K1")
	r.Declare(rowGC79SixFour, "EXTENSION-IDENTITY §6.0a, §6.3, §6.4 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.9 (ruled 2026-11-09) rule 2 and §6.4 — two configures (P1, P2) both mint for C (K1, K1′); Q revokes C's controller cert (identity:revoke_attestation, signed) → C presenting K1 and K1′ is refused 403 for both. K1 is at no slot")
	r.Declare(rowGC79Lockout, "EXTENSION-IDENTITY §6.0a, §6.3, §6.4 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.9 (ruled 2026-11-09) rule 4 — the lockout control: P1 configures (K1), P1 is revoked (K1 refused 403), P2 configures with the same controller_grants → C's new cap is not K1 and is admitted 200. A controller cap's created_at is the mint time, so a re-mint is new bytes")
	r.Declare(rowGC79OverRevoke, "EXTENSION-IDENTITY §6.0a, §6.3, §6.4 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.9 (ruled 2026-11-09) rules 1–3 — the over-revocation control: P1 configures (K1), P2 configures (K1′), P2 is revoked → K1′ refused 403, K1 admitted 200. K1's link still holds, whichever record is bound now")
	r.Declare(rowGC79SelfRooted, "EXTENSION-IDENTITY §6.0a, §6.3, §6.4 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.9 (ruled 2026-11-09) — the self-rooted control: P configures with controller_grants that cover configure (K1); C configures presenting K1 → 200, minting K2 under a record whose link is K1; K1 and K2 are both admitted 200. Then P is revoked → K1 refused, and K2, minted under a link that has ended, refused (a cascade's marker re-enters it)")
	r.Declare(rowGC774aLink, "EXTENSION-IDENTITY §3.6 step 4a, §9.2 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.7 rule 2 (ruled after cut D) — four-key, at the identity's agent: the peer trusts Q = [F]; Q certifies controller c (internal), c certifies identifier i (internal). M, a public agent cert for m signed by c, is created (400, kept bound: it is confined); then B, an internal cert m signs for n, is created → 400 attestation_not_verified, though B is not under public/. Control: the same with M signed by i → both 200")

	base := "validate/r79/" + suffix
	r.Run(rowGC79Escape, func() CheckOutcome { return gc79Escape(ctx, a, base+"/escape") })
	r.Run(rowGC79SixFour, func() CheckOutcome { return gc79SixFour(ctx, a, base+"/sixfour") })
	r.Run(rowGC79Lockout, func() CheckOutcome { return gc79Lockout(ctx, a, base+"/lockout") })
	r.Run(rowGC79OverRevoke, func() CheckOutcome { return gc79OverRevoke(ctx, a, base+"/over") })
	r.Run(rowGC79SelfRooted, func() CheckOutcome { return gc79SelfRooted(ctx, a, base+"/self") })
	r.Run(rowGC774aLink, func() CheckOutcome { return gc774aLink(ctx, a, base+"/step4a") })
}

// gc79Held is a controller cap as its controller holds it: the cap and the
// granter's signature over it.
type gc79Held struct {
	cap, sig entity.Entity
}

// gc79Rig is one row's quorum, its controller C (live), the presentation
// target, and the controller grants every record carries.
type gc79Rig struct {
	a      *PeerClient
	base   string
	id     cr76Quorum
	cert   hash.Hash
	target string
	grants []types.GrantEntry

	exp     *uint64 // every P's expires_at (caller)
	expRead bool
}

func gc79NewRig(ctx context.Context, a *PeerClient, base string, grants []types.GrantEntry) (*gc79Rig, error) {
	qd := newQD11(ctx, a, base)
	id, err := cr76NewQuorum(ctx, a, qd, "q")
	if err != nil {
		return nil, err
	}
	cert, err := mintAndSignControllerCert(ctx, a, identitysdk.NewClient(a), id.q, id.c.identity.ContentHash, one(id.m))
	if err != nil {
		return nil, err
	}
	target := base + "/" + qd.tag("target")
	if _, err := a.TreePut(ctx, target, id.m.identity); err != nil {
		return nil, fmt.Errorf("stage the target: %w", err)
	}
	if grants == nil {
		grants = cr76ControllerGrants(base)
	}
	return &gc79Rig{a: a, base: base, id: id, cert: cert, target: target, grants: grants}, nil
}

// caller mints a P with the handshake token's expires_at (none where it has
// none: then only revocation ends what the record mints). Every P of a row
// carries the SAME expires_at, so two records' controller caps differ in
// nothing but what the peer chooses: with created_at fixed, a re-mint would
// be the ended cap byte for byte (the lockout), and two records would share
// one cap. Read once per rig: a handshake token whose expires_at is read
// again later gives each P a different one, which hid go's lockout from
// this row until it was pinned.
func (g *gc79Rig) caller() (cr76Caller, error) {
	if !g.expRead {
		conn, err := g.a.ConnectionCapExpiresAt()
		if err != nil {
			return cr76Caller{}, err
		}
		g.exp, g.expRead = conn, true
	}
	return cr76MintCallerAt(g.a, g.base, g.exp)
}

// configure configures under p and returns the cap now at C's slot, as C
// holds it.
func (g *gc79Rig) configure(ctx context.Context, p cr76Caller, name string) (gc79Held, error) {
	st, code, cfg, err := cr76Configure(g.a, p, types.IdentityConfigureRequestData{TrustsQuorum: g.id.q, ControllerGrants: g.grants})
	if err != nil {
		return gc79Held{}, err
	}
	if st != 200 || len(cfg.LocalPeerToControllerCaps) != 1 {
		return gc79Held{}, fmt.Errorf("the configure under %s answered %d %q with %d caps; want 200 and one cap for C", name, st, code, len(cfg.LocalPeerToControllerCaps))
	}
	return g.held(ctx)
}

func (g *gc79Rig) held(ctx context.Context) (gc79Held, error) {
	capEnt, _, err := cr76ReadCap(ctx, g.a, g.id.c.identity.ContentHash)
	if err != nil {
		return gc79Held{}, err
	}
	sig, _, err := g.a.TreeGet(ctx, types.InvariantSignaturePath(string(g.a.RemotePeerID()), capEnt.ContentHash))
	if err != nil {
		return gc79Held{}, fmt.Errorf("the controller cap's signature is not at the local peer's invariant pointer: %w", err)
	}
	return gc79Held{cap: capEnt, sig: sig}, nil
}

// present is C presenting h: tree:get of the target.
func (g *gc79Rig) present(ctx context.Context, h gc79Held) (uint, string, error) {
	cc, err := connectAsKeypair(ctx, g.a.Addr(), g.id.c.kp)
	if err != nil {
		return 0, "", fmt.Errorf("connect as the controller: %w", err)
	}
	defer cc.Close()
	params, resource, err := tree.CreateGetRequest(g.target, "entity")
	if err != nil {
		return 0, "", err
	}
	env, _, err := cc.SendExecuteWithCap(ctx, fmt.Sprintf("entity://%s/system/tree", g.a.RemotePeerID()), "get", params, resource, h.cap, h.sig, nil)
	if err != nil {
		return 0, "", fmt.Errorf("tree:get as the controller: %w", err)
	}
	st, code, _, _ := extractStatusAndCode(env)
	return st, code, nil
}

// settle presents h until it answers want or 2 s pass: a seat may cascade
// after the revoke answers. Returns the last answer.
func (g *gc79Rig) settle(ctx context.Context, h gc79Held, want uint) (uint, string, error) {
	deadline := time.Now().Add(2 * time.Second)
	for {
		st, code, err := g.present(ctx, h)
		if err != nil || st == want || time.Now().After(deadline) {
			return st, code, err
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// expect presents each cap and names every one whose answer is not its want.
func (g *gc79Rig) expect(ctx context.Context, wants []gc79Want) (string, error) {
	for _, w := range wants {
		st, code, err := g.settle(ctx, w.h, w.status)
		if err != nil {
			return "", err
		}
		if st != w.status {
			return fmt.Sprintf("C presenting %s answered %d %q; want %d — %s", w.name, st, code, w.status, w.why), nil
		}
	}
	return "", nil
}

type gc79Want struct {
	name   string
	h      gc79Held
	status uint
	why    string
}

// leaveLive ends the row on a live record under a fresh P.
func (g *gc79Rig) leaveLive() {
	if p, err := cr76MintCaller(g.a, g.base); err == nil {
		_, _, _, _ = cr76Configure(g.a, p, types.IdentityConfigureRequestData{TrustsQuorum: g.id.q, ControllerGrants: cr76ControllerGrants(g.base)})
	}
}

func gc79Revoke(g *gc79Rig, p cr76Caller) error {
	if ok, why := revokeAtPeer(g.a, p.leaf, p.chain.included); !ok {
		return fmt.Errorf("revoke P: %s", why)
	}
	return nil
}

// twoRecords: P1 configures (K1), P2 configures (K1′), both admitted. Two
// records with the same terms must mint two caps: one cap under two links is
// ended by either, which the over-revocation row measures.
func (g *gc79Rig) twoRecords(ctx context.Context) (p1, p2 cr76Caller, k1, k1p gc79Held, fault string, err error) {
	if p1, err = g.caller(); err != nil {
		return
	}
	if p2, err = g.caller(); err != nil {
		return
	}
	if k1, err = g.configure(ctx, p1, "P1"); err != nil {
		return
	}
	if k1p, err = g.configure(ctx, p2, "P2"); err != nil {
		return
	}
	if k1.cap.ContentHash == k1p.cap.ContentHash {
		fault = "P1's and P2's configures, with the same controller_grants, minted the same controller cap for C: one cap under two links is ended by either link (repair set §7.9 rules 1–4; created_at is the mint time, and a mint that would reproduce a cap already granted takes a later one)"
		return
	}
	fault, err = g.expect(ctx, []gc79Want{
		{"K1 (P1's record, replaced)", k1, 200, "control: before any revocation"},
		{"K1′ (P2's record, bound)", k1p, 200, "control: before any revocation"},
	})
	return
}

func gc79Escape(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	g, err := gc79NewRig(ctx, a, base, nil)
	if err != nil {
		return fixtureFail(err)
	}
	defer g.leaveLive()
	p1, _, k1, k1p, fault, err := g.twoRecords(ctx)
	if err != nil {
		return fixtureFail(err)
	}
	if fault != "" {
		return FailCheck(fault)
	}
	if err := gc79Revoke(g, p1); err != nil {
		return fixtureFail(err)
	}
	fault, err = g.expect(ctx, []gc79Want{
		{"K1", k1, 403, "P1, the link K1's record was minted under, is revoked; a cascade that reads only the current record (P2's) or only the slots (K1′) misses K1, which then fails open (repair set §7.9 rule 2)"},
		{"K1′", k1p, 200, "P2's link holds"},
	})
	if err != nil {
		return fixtureFail(err)
	}
	if fault != "" {
		return FailCheck(fault)
	}
	return PassCheck("P1 configures (K1), P2 configures (K1′ over K1); P1 revoked → K1 403, K1′ 200")
}

func gc79SixFour(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	g, err := gc79NewRig(ctx, a, base, nil)
	if err != nil {
		return fixtureFail(err)
	}
	defer g.leaveLive()
	_, _, k1, k1p, fault, err := g.twoRecords(ctx)
	if err != nil {
		return fixtureFail(err)
	}
	if fault != "" {
		return FailCheck(fault)
	}
	st, rev, err := identitysdk.NewClient(a).RevokeAttestationBy(ctx, g.cert, "r79 §6.4 cascade", g.id.q, carry(g.id.m)...)
	if err != nil || st != 200 || rev.RevocationHash.IsZero() {
		return fixtureFail(fmt.Errorf("Q revokes C's controller cert: status=%d err=%v", st, err))
	}
	fault, err = g.expect(ctx, []gc79Want{
		{"K1", k1, 403, "C's controller cert is revoked; §6.4 marks every cap granted to C, and K1 is at no slot (repair set §7.9 rule 2)"},
		{"K1′", k1p, 403, "C's controller cert is revoked (§6.4)"},
	})
	if err != nil {
		return fixtureFail(err)
	}
	if fault != "" {
		return FailCheck(fault)
	}
	return PassCheck("two configures mint K1, K1′ for C; Q revokes C's cert → K1 403, K1′ 403")
}

func gc79Lockout(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	g, err := gc79NewRig(ctx, a, base, nil)
	if err != nil {
		return fixtureFail(err)
	}
	defer g.leaveLive()
	p1, err := g.caller()
	if err != nil {
		return fixtureFail(err)
	}
	k1, err := g.configure(ctx, p1, "P1")
	if err != nil {
		return fixtureFail(err)
	}
	if err := gc79Revoke(g, p1); err != nil {
		return fixtureFail(err)
	}
	if fault, err := g.expect(ctx, []gc79Want{{"K1", k1, 403, "control: P1 is revoked (§7.6 item 4), so the re-mint below is measured after an ended cap"}}); err != nil {
		return fixtureFail(err)
	} else if fault != "" {
		return FailCheck(fault)
	}
	p2, err := g.caller()
	if err != nil {
		return fixtureFail(err)
	}
	k2, err := g.configure(ctx, p2, "P2")
	if err != nil {
		return fixtureFail(err)
	}
	if k2.cap.ContentHash == k1.cap.ContentHash {
		return FailCheck("P2 configures with the same controller_grants and C's slot binds K1 again, the cap P1's revocation ended: the controller is locked out. A controller cap's created_at is its mint time (core §6.2; repair set §7.9 rule 4)")
	}
	if fault, err := g.expect(ctx, []gc79Want{{"the new cap", k2, 200, "P2's link holds and the cap is new (repair set §7.9 rule 4)"}}); err != nil {
		return fixtureFail(err)
	} else if fault != "" {
		return FailCheck(fault)
	}
	terms := func(h gc79Held) string {
		cd, err := types.CapabilityTokenDataFromEntity(h.cap)
		if err != nil {
			return "?"
		}
		exp := "none"
		if cd.ExpiresAt != nil {
			exp = fmt.Sprint(*cd.ExpiresAt)
		}
		return fmt.Sprintf("created_at %d, expires_at %s", cd.CreatedAt, exp)
	}
	return PassCheck(fmt.Sprintf("P1 (K1) revoked → K1 403; P2, same grants → a new cap, 200 (K1: %s; new: %s)", terms(k1), terms(k2)))
}

func gc79OverRevoke(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	g, err := gc79NewRig(ctx, a, base, nil)
	if err != nil {
		return fixtureFail(err)
	}
	defer g.leaveLive()
	_, p2, k1, k1p, fault, err := g.twoRecords(ctx)
	if err != nil {
		return fixtureFail(err)
	}
	if fault != "" {
		return FailCheck(fault)
	}
	if err := gc79Revoke(g, p2); err != nil {
		return fixtureFail(err)
	}
	fault, err = g.expect(ctx, []gc79Want{
		{"K1′", k1p, 403, "control: P2, the bound record's link, is revoked (§7.6 item 4)"},
		{"K1", k1, 200, "P1, the link K1 was minted under, still holds: replacing a record revokes nothing, and a cascade marks only caps under a link that ended (repair set §7.9 rules 2 and 3)"},
	})
	if err != nil {
		return fixtureFail(err)
	}
	if fault != "" {
		return FailCheck(fault)
	}
	return PassCheck("P1 (K1), P2 (K1′); P2 revoked → K1′ 403, K1 200")
}

func gc79SelfRooted(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	grants := append([]types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/identity"}},
		Resources:  types.CapabilityScope{Include: []string{identity.PeerConfigPath}},
		Operations: types.CapabilityScope{Include: []string{"configure"}},
	}}, cr76ControllerGrants(base)...)
	g, err := gc79NewRig(ctx, a, base, grants)
	if err != nil {
		return fixtureFail(err)
	}
	defer g.leaveLive()
	p, err := g.caller()
	if err != nil {
		return fixtureFail(err)
	}
	k1, err := g.configure(ctx, p, "P")
	if err != nil {
		return fixtureFail(err)
	}
	// C configures, presenting K1.
	cc, err := connectAsKeypair(ctx, a.Addr(), g.id.c.kp)
	if err != nil {
		return fixtureFail(fmt.Errorf("connect as the controller: %w", err))
	}
	params, err := types.IdentityConfigureRequestData{TrustsQuorum: g.id.q, ControllerGrants: grants}.ToEntity()
	if err != nil {
		cc.Close()
		return fixtureFail(err)
	}
	env, _, err := cc.SendExecuteWithCap(ctx, fmt.Sprintf("entity://%s/system/identity", a.RemotePeerID()), "configure", params,
		&types.ResourceTarget{Targets: []string{identity.PeerConfigPath}}, k1.cap, k1.sig, nil)
	cc.Close()
	if err != nil {
		return fixtureFail(fmt.Errorf("configure as the controller: %w", err))
	}
	if st, code, _, _ := extractStatusAndCode(env); st != 200 {
		return FailCheck(fmt.Sprintf("C configuring under its own controller cap K1, with controller_grants equal to K1's, answered %d %q; want 200", st, code))
	}
	k2, err := g.held(ctx)
	if err != nil {
		return fixtureFail(err)
	}
	if k2.cap.ContentHash == k1.cap.ContentHash {
		return FailCheck("C configured under K1 and its slot still binds K1: the record minted under K1 minted no new cap (repair set §7.9; §7.6 rule 1)")
	}
	if fault, err := g.expect(ctx, []gc79Want{
		{"K1", k1, 200, "a configure under K1 revokes nothing by itself (repair set §7.9 rule 3); a rule that revoked the replaced record's caps would lock C out here"},
		{"K2", k2, 200, "K2's link is K1, which holds"},
	}); err != nil {
		return fixtureFail(err)
	} else if fault != "" {
		return FailCheck(fault)
	}
	if err := gc79Revoke(g, p); err != nil {
		return fixtureFail(err)
	}
	if fault, err := g.expect(ctx, []gc79Want{
		{"K1", k1, 403, "P, K1's record's link, is revoked"},
		{"K2", k2, 403, "K1 is marked, and K2 was minted under a record whose link is K1: a marker the cascade writes re-enters it (repair set §7.9 rule 2)"},
	}); err != nil {
		return fixtureFail(err)
	} else if fault != "" {
		return FailCheck(fault)
	}
	return PassCheck("C configures under K1 → 200, K2; K1 200, K2 200; P revoked → K1 403, K2 403")
}

// gc774aLink: four-key at the identity's agent. The middle cert M is a
// public agent cert; the cert below it, B, is internal, so step 4a never
// refuses B on its own and a refusal of B is the link's.
func gc774aLink(ctx context.Context, a *PeerClient, base string) CheckOutcome {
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
		create := func(attesting hash.Hash, attested, signer multiSigSigner, function, mode string) (uint, hash.Hash, error) {
			props, err := types.EncodeProperties(types.IdentityCertProperties{Kind: types.KindIdentityCert, Function: function, Mode: mode})
			if err != nil {
				return 0, hash.Hash{}, err
			}
			cctx, cancel := context.WithTimeout(ctx, vo77CreateLimit)
			defer cancel()
			st, res, err := idc.CreateAttestation(cctx, types.AttestationData{Attesting: attesting, Attested: attested.identity.ContentHash, Properties: props}, carry(signer)...)
			return st, res.AttestationHash, err
		}
		if st, _, err := create(qr.QuorumID, c, f, types.FunctionController, types.ModeInternal); err != nil || st != 200 {
			return fixtureFail(fmt.Errorf("Q's internal controller cert for c: status=%d err=%v", st, err))
		}
		if st, _, err := create(c.identity.ContentHash, i, c, types.FunctionIdentifier, types.ModeInternal); err != nil || st != 200 {
			return fixtureFail(fmt.Errorf("c's identifier cert for i: status=%d err=%v", st, err))
		}
		signer := i
		if arm == "controller" {
			signer = c
		}
		stM, mid, err := create(signer.identity.ContentHash, m, signer, types.FunctionAgent, types.ModePublic)
		if err != nil {
			return fixtureFail(fmt.Errorf("create M: %w", err))
		}
		if arm == "identifier" && stM != 200 {
			return FailCheck(fmt.Sprintf("control: M, a public agent cert signed by the identifier i, answered %d; want 200 (i is the handle, not confined)", stM))
		}
		if arm == "controller" {
			if !fixtureCreated(stM, mid) || stM == 200 {
				return FailCheck(fmt.Sprintf("M, a public agent cert signed by the four-key internal controller c, answered %d; want 400 attestation_not_verified with the binding kept (§9.2, §6.3)", stM))
			}
			if ok, err := capBoundAt(ctx, a, identity.PublicCertPath(mid)); err != nil {
				return fixtureFail(err)
			} else if !ok {
				return FailCheck("M answered 400 and was unbound: a local create keeps the binding (§6.3), so the row cannot place a confined statement in a chain")
			}
		}
		stB, _, err := create(m.identity.ContentHash, n, m, types.FunctionAgent, types.ModeInternal)
		if err != nil {
			return fixtureFail(fmt.Errorf("create B: %w", err))
		}
		switch arm {
		case "identifier":
			if stB != 200 {
				return FailCheck(fmt.Sprintf("control: B, an internal cert below M (signed by the identifier), answered %d; want 200, so a refusal in the other arm would not be attributable to step 4a", stB))
			}
		case "controller":
			if stB == 200 {
				return FailCheck("B, an internal cert whose only road to the quorum runs through M — a public statement signed by the confined internal controller — answered 200: §9.2 was not asked of the link (§3.6 step 4a; repair set §7.7 rule 2)")
			}
			if stB != 400 {
				return FailCheck(fmt.Sprintf("B below the confined link M answered %d; want 400 attestation_not_verified", stB))
			}
		}
	}
	return PassCheck("M signed by i → 200 and B below it 200; M signed by c → 400 (kept) and B below it 400 attestation_not_verified")
}
