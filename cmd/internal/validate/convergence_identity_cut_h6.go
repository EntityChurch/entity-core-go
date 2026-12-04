package validate

import (
	"bytes"
	"context"
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	identitysdk "go.entitychurch.org/entity-core-go/ext/identity/sdk"
)

// IDENTITY repair set §7.15 (arch ROUTING-2026-11-10-c §2; cut H-6): a walk
// counts a statement only where identity_verify_link passes for it, and no
// verdict depends on which chain is tried first. Each line of §7.15's "What a
// check set must drive" is a row here.
//
//   - rule 2: the holders walk's two predicates read identity_verify_link, so
//     the anchor's revocation of a handoff (step 3) and a handoff to a
//     confined key (step 4a) move nothing.
//   - rule 1: identity_find_authorizing keeps only verified candidates, and
//     the loop after step 5's walk goes: a cert verifies when some chain of
//     verified links reaches a quorum link.
//
// Rows ① and ② and the resolver row use identity_r81's rig (r80Rig,
// r82Handed), where the reader trusts Q. Row ③ uses
// identity_r77's: a cert is judged by its create, 200 or 400.

const (
	rowR83AnchorRevokesHandoff = "identity_r83_the_anchors_revocation_of_the_handoff_ends_the_new_keys_cap"
	rowR83NewKeyRevokes        = "identity_r83_a_revocation_of_the_handoff_by_its_new_key_ends_nothing"
	rowR83ConfinedHandoff      = "identity_r83_a_handoff_to_a_confined_key_moves_nothing"
	rowR83OrderRevokedFirst    = "identity_r83_a_cert_verifies_when_the_road_tried_first_is_revoked"
	rowR83OrderRevokedSecond   = "identity_r83_a_cert_verifies_when_the_road_tried_second_is_revoked"
	rowR83OrderBothRevoked     = "identity_r83_a_cert_with_both_roads_revoked_is_refused"

	rowQR83Resolver = "identity_resolved_the_anchors_revocation_of_the_handoff_resolves_the_rotated_key"
)

func addIdentityCutH6Rows(r *CheckRunner, ctx context.Context, a *PeerClient, suffix string) {
	r.Declare(rowR83AnchorRevokesHandoff, "EXTENSION-IDENTITY §3.6 step 3, §4.3, §6.3 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.15 rule 2 — after identity_r81_a_handoff_arriving_by_sync's H (C → N), Q's revocation of H (signed by Q's member) arrives by system/tree:merge → N presenting K_N is refused 403, and a configure under a fresh P mints one cap, C's. A walk counts only what the verifier accepts: the anchor's revocation of the handoff counts, and C is the head again")
	r.Declare(rowR83NewKeyRevokes, "EXTENSION-IDENTITY §3.6 step 3, §6.3 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.15 rule 2 control — after H (C → N), N's revocation of H (signed by N, which is neither H's issuer nor the anchor) arrives by system/tree:merge and stays bound → N presenting K_N is still admitted 200. A revocation that does not count moves nothing")
	r.Declare(rowR83ConfinedHandoff, "EXTENSION-IDENTITY §3.6 step 4a, §9.2, §4.3 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.15 rule 2 — holding K_C; Q certifies M as an internal controller and M certifies S as a sub-controller (both by identity:create_attestation), so S is in §9.2's set. C's public handoff of its cert to S (signed by C and S) arrives by system/tree:merge → S is minted no cap, C presenting K_C is still admitted 200, and a configure under a fresh P mints C's cap and not S's. A handoff the verifier refuses at step 4a moves nothing")
	r.Declare(rowR83OrderRevokedFirst, "EXTENSION-IDENTITY §3.6 step 5, EXTENSION-ATTESTATION §5.1 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.15 rule 1 — Q = [F] trusted; Q certifies C and K (controllers), C and K each certify S (sub-controllers X and Y, internal); Q revokes the one of X and Y whose content_hash sorts first → the create of an agent cert signed by S answers 200. A cert verifies when some chain of verified links reaches a quorum link, whichever chain is tried first")
	r.Declare(rowR83OrderRevokedSecond, "EXTENSION-IDENTITY §3.6 step 5, EXTENSION-ATTESTATION §5.1 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.15 rule 1 — the same rig; Q revokes the one of X and Y whose content_hash sorts second → the create of an agent cert signed by S answers 200. With its first-ordered sibling, the row drives both orders")
	r.Declare(rowR83OrderBothRevoked, "EXTENSION-IDENTITY §3.6 step 5 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.15 rule 1 control — the same rig; Q revokes both X and Y → the create of an agent cert signed by S answers 400 attestation_not_verified")
	r.Declare(rowQR83Resolver, "EXTENSION-IDENTITY §3.6 walk_cert_chain_to_current_controller, EXTENSION-QUORUM §4.2 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.15 rule 2 — on identity_r81's rig, identity-resolved G = [Q]. Control: after H (C → N), N's statement is valid as G's and C's is not. Q's revocation of H arrives by system/tree:merge → C's statement is valid as G's and N's is not. The resolver's walk counts only what the verifier accepts")

	base := "validate/r83/" + suffix
	r.Run(rowR83AnchorRevokesHandoff, func() CheckOutcome { return r83AnchorRevokesHandoff(ctx, a, base+"/anchor") })
	r.Run(rowR83NewKeyRevokes, func() CheckOutcome { return r83NewKeyRevokes(ctx, a, base+"/newkey") })
	r.Run(rowR83ConfinedHandoff, func() CheckOutcome { return r83ConfinedHandoff(ctx, a, base+"/confined") })
	r.Run(rowR83OrderRevokedFirst, func() CheckOutcome { return r83Order(ctx, a, base+"/first", "first") })
	r.Run(rowR83OrderRevokedSecond, func() CheckOutcome { return r83Order(ctx, a, base+"/second", "second") })
	r.Run(rowR83OrderBothRevoked, func() CheckOutcome { return r83Order(ctx, a, base+"/both", "both") })
	r.Run(rowQR83Resolver, func() CheckOutcome { return qr83Resolver(ctx, a, base+"/resolver") })
}

func r83AnchorRevokesHandoff(ctx context.Context, a *PeerClient, base string) CheckOutcome {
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
	if _, err := r80Arrive(ctx, a, r82Revocation(g.id.q, hh), g.id.m); err != nil {
		return fixtureFail(fmt.Errorf("Q's revocation of H: %w", err))
	}
	if fault, err := g.as(n).expect(ctx, []gc79Want{{"K_N (the revoked handoff's key's)", kn, 403, "the anchor's revocation of the handoff counts at step 3, so the walk does not count the handoff and N holds nothing (repair set §7.15 rule 2)"}}); err != nil {
		return fixtureFail(err)
	} else if fault != "" {
		return FailCheck(fault)
	}
	minted, total, o := r82ConfigureMints(ctx, a, g, g.id.c, n)
	if o != nil {
		return *o
	}
	if minted[n.identity.ContentHash] {
		return FailCheck("a configure after Q's revocation of C's handoff minted N a cap: the walk counted a handoff the verifier refuses at step 3, so the anchor's own revocation is weaker than the key it revokes (repair set §7.15 rule 2)")
	}
	if !minted[g.id.c.identity.ContentHash] || total != 1 {
		return FailCheck(fmt.Sprintf("a configure after Q's revocation of C's handoff reported %d caps, C's among them=%v; want C's alone: the road reads as though H was never made (repair set §7.15 rule 2)", total, minted[g.id.c.identity.ContentHash]))
	}
	return PassCheck("after H (C → N), Q's revocation of H → K_N 403, and configure mints C's cap alone")
}

func r83NewKeyRevokes(ctx context.Context, a *PeerClient, base string) CheckOutcome {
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
	if _, err := r80Arrive(ctx, a, r82Revocation(n.identity.ContentHash, hh), n); err != nil {
		return fixtureFail(fmt.Errorf("N's revocation of H (repair set §7.4: phase 2a never unbinds one): %w", err))
	}
	// A seat may cascade after the merge answers: give it the time settle
	// gives a 403, then require 200.
	time.Sleep(2 * time.Second)
	if fault, err := g.as(n).expect(ctx, []gc79Want{{"K_N", kn, 200, "a revocation of H by N, neither H's issuer nor the anchor, counts toward nothing (repair set §7.15 rule 2 control)"}}); err != nil {
		return fixtureFail(err)
	} else if fault != "" {
		return FailCheck(fault)
	}
	return PassCheck("after H (C → N), N's revocation of H arrives and stays bound → K_N still 200")
}

func r83ConfinedHandoff(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	g, qd, err := r80Rig(ctx, a, base)
	if err != nil {
		return fixtureFail(err)
	}
	defer g.leaveLive()
	ks, err := qd.keys(2)
	if err != nil {
		return fixtureFail(err)
	}
	m, s := ks[0], ks[1]
	cert, kc, o := r81Start(ctx, a, g)
	if o != nil {
		return *o
	}
	idc := identitysdk.NewClient(a)
	if st, _, _, err := r83Create(ctx, idc, g.id.q, m, g.id.m, types.FunctionController); err != nil || st != 200 {
		return fixtureFail(fmt.Errorf("Q's internal controller cert for M: status=%d err=%v", st, err))
	}
	if st, _, _, err := r83Create(ctx, idc, m.identity.ContentHash, s, m, types.FunctionController); err != nil || st != 200 {
		return fixtureFail(fmt.Errorf("M's sub-controller cert for S: status=%d err=%v", st, err))
	}
	if _, _, err := r82ArriveBound(ctx, a, r81Handoff(g.id.c, s, cert), g.id.c, s); err != nil {
		return fixtureFail(fmt.Errorf("C's handoff to S by tree:merge: %w", err))
	}
	if minted, err := cr76WaitCap(ctx, a, s.identity.ContentHash, 2*time.Second); err != nil {
		return fixtureFail(err)
	} else if minted {
		return FailCheck("C's public handoff of its cert to S, a sub-controller in §9.2's set, minted S a controller cap: the walk counted a handoff the verifier refuses at step 4a (repair set §7.15 rule 2)")
	}
	if fault, err := g.expect(ctx, []gc79Want{{"K_C", kc, 200, "a handoff the verifier refuses moves nothing, so C still holds (repair set §7.15 rule 2)"}}); err != nil {
		return fixtureFail(err)
	} else if fault != "" {
		return FailCheck(fault)
	}
	minted, _, o := r82ConfigureMints(ctx, a, g, g.id.c, s)
	if o != nil {
		return *o
	}
	if minted[s.identity.ContentHash] || !minted[g.id.c.identity.ContentHash] {
		return FailCheck(fmt.Sprintf("a configure after C's handoff to a confined key minted C=%v, S=%v; want C's cap and not S's (repair set §7.15 rule 2)", minted[g.id.c.identity.ContentHash], minted[s.identity.ContentHash]))
	}
	return PassCheck("C's public handoff to sub-controller S → S has no cap, K_C still 200, and configure mints C's cap and not S's")
}

// r83Create creates attesting's internal identity-cert of function for
// attested, carrying signer's signature, under identity_r77's deadline.
func r83Create(ctx context.Context, idc *identitysdk.Client, attesting hash.Hash, attested, signer multiSigSigner, function string) (uint, hash.Hash, time.Duration, error) {
	props, err := types.EncodeProperties(types.IdentityCertProperties{Kind: types.KindIdentityCert, Function: function, Mode: types.ModeInternal})
	if err != nil {
		return 0, hash.Hash{}, 0, err
	}
	cctx, cancel := context.WithTimeout(ctx, vo77CreateLimit)
	defer cancel()
	start := time.Now()
	st, res, err := idc.CreateAttestation(cctx, types.AttestationData{
		Attesting: attesting, Attested: attested.identity.ContentHash, Properties: props,
	}, carry(signer)...)
	return st, res.AttestationHash, time.Since(start).Round(time.Millisecond), err
}

// r83Order is §7.15's order line. S has two authorizing certs, X from C and
// Y from K, each with its own road to Q; which one a walk tries first is
// their content_hash order (§3.6 step 5), read here, so the row names the
// order it drives instead of leaving it to the keys. revoke is "first",
// "second" or "both".
func r83Order(ctx context.Context, a *PeerClient, base, revoke string) CheckOutcome {
	q := newQD11(ctx, a, base)
	ks, err := q.keys(5)
	if err != nil {
		return fixtureFail(err)
	}
	f, c, k, s, agent := ks[0], ks[1], ks[2], ks[3], ks[4]
	idc := identitysdk.NewClient(a)
	st, qr, err := idc.CreateQuorum(ctx, ids(f), 1, base+"/q")
	if err != nil || st != 200 {
		return fixtureFail(fmt.Errorf("create_quorum: status=%d err=%v", st, err))
	}
	// A quorum's revocation counts only under the reader's own anchor.
	if st, _, err := idc.Configure(ctx, types.IdentityConfigureRequestData{TrustsQuorum: qr.QuorumID}); err != nil || st != 200 {
		return fixtureFail(fmt.Errorf("configure trusts_quorum = Q: status=%d err=%v", st, err))
	}
	for _, key := range []multiSigSigner{c, k} {
		if st, _, _, err := r83Create(ctx, idc, qr.QuorumID, key, f, types.FunctionController); err != nil || st != 200 {
			return fixtureFail(fmt.Errorf("Q's controller cert: status=%d err=%v", st, err))
		}
	}
	st, x, _, err := r83Create(ctx, idc, c.identity.ContentHash, s, c, types.FunctionController)
	if err != nil || st != 200 {
		return fixtureFail(fmt.Errorf("X, C's cert for S: status=%d err=%v", st, err))
	}
	st, y, _, err := r83Create(ctx, idc, k.identity.ContentHash, s, k, types.FunctionController)
	if err != nil || st != 200 {
		return fixtureFail(fmt.Errorf("Y, K's cert for S: status=%d err=%v", st, err))
	}
	first, second := x, y
	if bytes.Compare(y.Bytes(), x.Bytes()) < 0 {
		first, second = y, x
	}
	var revoked []hash.Hash
	switch revoke {
	case "first":
		revoked = []hash.Hash{first}
	case "second":
		revoked = []hash.Hash{second}
	default:
		revoked = []hash.Hash{first, second}
	}
	for _, h := range revoked {
		st, rev, err := idc.RevokeAttestationBy(ctx, h, "r83 a revoked road", qr.QuorumID, carry(f)...)
		if err != nil || !fixtureCreated(st, rev.RevocationHash) {
			return fixtureFail(fmt.Errorf("Q revokes S's authorizing cert: status=%d err=%v", st, err))
		}
	}
	st, _, took, err := r83Create(ctx, idc, s.identity.ContentHash, agent, s, types.FunctionAgent)
	if err != nil {
		return FailCheck(fmt.Sprintf("the create of S's agent cert did not answer within %s: %v", vo77CreateLimit, err))
	}
	if revoke == "both" {
		if st == 200 {
			return FailCheck("Q revoked both of S's authorizing certs and the create of S's agent cert answered 200: a road through a revoked link verified (§3.6 step 3 per link)")
		}
		if st != 400 {
			return FailCheck(fmt.Sprintf("the create of S's agent cert with both roads revoked answered %d; want 400 attestation_not_verified", st))
		}
		return PassCheck(fmt.Sprintf("both of S's roads revoked → the create of S's agent cert answers 400 (in %s)", took))
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("Q revoked the authorizing cert of S that a walk tries %s, S's other road is good, and the create of S's agent cert answered %d: the verdict depends on which chain is tried first (repair set §7.15 rule 1; EXTENSION-ATTESTATION §5.1: a chain is valid if one exists)", revoke, st))
	}
	return PassCheck(fmt.Sprintf("the road tried %s revoked, the other good → the create of S's agent cert answers 200 (in %s)", revoke, took))
}

// qr83Resolver is §7.15 rule 2's resolver line on identity_r81's rig, where
// the reader trusts Q, so Q's revocation of the handoff counts at step 3.
func qr83Resolver(ctx context.Context, a *PeerClient, base string) CheckOutcome {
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
	if _, err := r80Arrive(ctx, a, r82Revocation(g.id.q, hh), g.id.m); err != nil {
		return fixtureFail(fmt.Errorf("Q's revocation of H: %w", err))
	}
	if o := qd.check(gID, gPath, "after Q's revocation of C's handoff", "the anchor's revocation of the handoff counts, so the resolver's walk does not count the handoff and C is the head again (repair set §7.15 rule 2)",
		qd11Expect{"C's statement", one(g.id.c), true}, qd11Expect{"N's statement", one(n), false}); o != nil {
		return *o
	}
	return PassCheck("identity-resolved G = [Q]: after C's handoff to N, N's statement is G's; after Q's revocation of the handoff, C's is, and N's is not")
}
