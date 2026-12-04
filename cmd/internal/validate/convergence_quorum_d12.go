package validate

import (
	"context"
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/identity"
	identitysdk "go.entitychurch.org/entity-core-go/ext/identity/sdk"
)

// Companion DRAFT 12 §4 (items 32, 33, 36, 38, 39). Each fixture is its
// own, so one row's failure never blinds another:
//
//   - a fork's answer on the wire (item 38)
//   - a chain of three is walked to its head (item 32)
//   - a retired set cannot roll the chain back (item 32)
//   - a quorum's revocation of its own event is final (item 33)
//   - configure ignores an unverified controller (item 36)
//   - an identity-resolved quorum verifies once resolved (item 39)
//
// The row "a synced update keeps for the resolved set" (item 34) is
// in-process where the order is concerned, as the row itself says (go:
// TestQuorumSyncKeepsByTheResolvedSet). "An unverified link carries nothing
// above it", "an unsigned controller cert controls nothing" and "recognition
// counts only signed certs" are DRAFT 11 rows already driven
// (convergence_quorum_d11.go, convergence_role_recognition_signed.go).

const (
	rowQD12ForkWire        = "quorum_fork_answer_on_the_wire"
	rowQD12ChainOfThree    = "quorum_chain_of_three_walked_to_its_head"
	rowQD12RetiredSet      = "quorum_retired_set_cannot_roll_the_chain_back"
	rowQD12RevocationFinal = "quorum_own_revocation_is_final"
	rowQD12ConfigureJunk   = "identity_configure_ignores_an_unverified_controller"
	rowQD12ResolvedOnce    = "identity_resolved_quorum_verifies_once_resolved"
)

func addQuorumD12Rows(r *CheckRunner, ctx context.Context, a *PeerClient, suffix string) {
	r.Declare(rowQD12ForkWire, "EXTENSION-QUORUM §6.4 with the post-0.8.3.30 C extension companion DRAFT 12 item 38 (its proposed code table) — Q = [F1, F2], K = 2, forked by two first updates both signed → quorum:verify 200 {valid: false, signed_by: [], reason: \"quorum_chain_forked\"}; an initial quorum:publish → 409 quorum_chain_forked. Control: U1 alone → quorum:verify of N's statement valid, no reason")
	r.Declare(rowQD12ChainOfThree, "EXTENSION-ATTESTATION §5.3, EXTENSION-QUORUM §4.2 with the post-0.8.3.30 C extension companion DRAFT 12 item 32 — Q = [S0], U1 → [S1], U2 → [S2], U3 → [S3], each signed by the set before it → S3's statement valid as Q's; S0's, S1's and S2's not")
	r.Declare(rowQD12RetiredSet, "EXTENSION-ATTESTATION §5.3 with the post-0.8.3.30 C extension companion DRAFT 12 item 32 — the chain of three plus a revocation of U2 signed by S2 → S3's valid, S0's not. Control, on its own chain carrying no other revocation (companion DRAFT 13 §4): a revocation of U3 signed by S3 → S2's valid")
	r.Declare(rowQD12RevocationFinal, "EXTENSION-QUORUM §4.2 with the post-0.8.3.30 C extension companion DRAFT 12 item 33 — Q = [F], U to [N] signed by F, a revocation R of U signed by N → F's valid; then a revocation of R signed by N → F's still valid, N's not")
	r.Declare(rowQD12ConfigureJunk, "EXTENSION-IDENTITY §6.0a with the post-0.8.3.30 C extension companion DRAFT 12 item 36 — a genuine controller cert and an unsigned one under the trusted quorum → configure 200 with one capability, the genuine controller's (403 controller_invalid is retired)")
	r.Declare(rowQD12ResolvedOnce, "EXTENSION-QUORUM §4.1, §5.2 with the post-0.8.3.30 C extension companion DRAFT 12 item 39 — quorum:verify over an identity-resolved [I1, I2], K = 2, statement signed by both members' controllers → valid. Control: signed by one → not valid")

	base := "validate/qd12/" + suffix
	r.Run(rowQD12ForkWire, func() CheckOutcome { return qd12ForkWire(ctx, a, base+"/forkwire") })
	r.Run(rowQD12ChainOfThree, func() CheckOutcome { return qd12ChainOfThree(ctx, a, base+"/three") })
	r.Run(rowQD12RetiredSet, func() CheckOutcome { return qd12RetiredSet(ctx, a, base+"/retired") })
	r.Run(rowQD12RevocationFinal, func() CheckOutcome { return qd12RevocationFinal(ctx, a, base+"/final") })
	r.Run(rowQD12ConfigureJunk, func() CheckOutcome { return qd12ConfigureJunk(ctx, a, base+"/cfg") })
	r.Run(rowQD12ResolvedOnce, func() CheckOutcome { return qd12ResolvedOnce(ctx, a, base+"/once") })
}

// --- item 38 --------------------------------------------------------------

// qd12VerifyRaw is quorum:verify with the result's fields read as present or
// absent, which QuorumVerifyResultData cannot tell apart.
type qd12VerifyRaw struct {
	status   uint
	code     string
	valid    bool
	signedBy *[]hash.Hash
	reason   *string
}

func (q *qd11) verifyRaw(qID hash.Hash, qPath string, by ...multiSigSigner) (qd12VerifyRaw, error) {
	var out qd12VerifyRaw
	_, stmt, err := makeAuxSigner()
	if err != nil {
		return out, err
	}
	if _, err := q.a.TreePut(q.ctx, q.base+"/"+q.tag("stmt"), stmt); err != nil {
		return out, fmt.Errorf("stage statement: %w", err)
	}
	if err := q.sign(stmt.ContentHash, by...); err != nil {
		return out, err
	}
	vp, err := types.QuorumVerifyRequestData{EntityHash: stmt.ContentHash, QuorumID: qID}.ToEntity()
	if err != nil {
		return out, err
	}
	resp, env, _, err := q.a.SendExecuteRaw(q.ctx, fmt.Sprintf("entity://%s/system/quorum", q.a.RemotePeerID()), "verify", vp,
		&types.ResourceTarget{Targets: []string{qPath}})
	if err != nil {
		return out, fmt.Errorf("quorum:verify: %w", err)
	}
	out.status = resp.Status
	if resp.Status != 200 {
		_, out.code, _, _ = extractStatusAndCode(env)
		return out, nil
	}
	var res struct {
		Valid    bool         `cbor:"valid"`
		SignedBy *[]hash.Hash `cbor:"signed_by"`
		Reason   *string      `cbor:"reason"`
	}
	if _, err := decodeResultData(resp, &res); err != nil {
		return out, err
	}
	out.valid, out.signedBy, out.reason = res.Valid, res.SignedBy, res.Reason
	return out, nil
}

func qd12ForkWire(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	ks, err := q.keys(3)
	if err != nil {
		return fixtureFail(err)
	}
	f1, f2, n := ks[0], ks[1], ks[2]
	qID, qPath, err := q.quorum(ids(f1, f2), 2, "")
	if err != nil {
		return fixtureFail(err)
	}
	now := uint64(time.Now().UnixMilli())
	t1, t2 := now-20_000, now-10_000
	u1, err := q.update(qID, ids(n), 1, nil, &t1)
	if err != nil {
		return fixtureFail(err)
	}
	if err := q.sign(u1, f1, f2); err != nil {
		return fixtureFail(err)
	}
	ctl, err := q.verifyRaw(qID, qPath, n)
	if err != nil {
		return fixtureFail(err)
	}
	if ctl.status != 200 || !ctl.valid || ctl.reason != nil {
		return FailCheck(fmt.Sprintf("control, U1 alone: quorum:verify of N's statement answered %d %q valid=%v reason=%v; want 200, valid, no reason", ctl.status, ctl.code, ctl.valid, derefReason(ctl.reason)))
	}
	u1b, err := q.update(qID, ids(f1, f2), 2, nil, &t2)
	if err != nil {
		return fixtureFail(err)
	}
	if err := q.sign(u1b, f1, f2); err != nil {
		return fixtureFail(err)
	}
	got, err := q.verifyRaw(qID, qPath, n)
	if err != nil {
		return fixtureFail(err)
	}
	if got.status != 200 {
		return FailCheck(fmt.Sprintf("forked: quorum:verify answered %d %q; want 200 — a fork is a read's answer, not a refusal (item 38)", got.status, got.code))
	}
	if got.valid || got.reason == nil || *got.reason != types.QuorumVerifyReasonChainForked {
		return FailCheck(fmt.Sprintf("forked: quorum:verify valid=%v reason=%v; want valid false, reason %q (item 38)", got.valid, derefReason(got.reason), types.QuorumVerifyReasonChainForked))
	}
	if got.signedBy == nil || len(*got.signedBy) != 0 {
		return FailCheck(fmt.Sprintf("forked: quorum:verify signed_by=%v; want [] — signed_by is required in §6.4's result, and no set is determined", got.signedBy))
	}
	params, err := types.QuorumPublishRequestData{QuorumID: qID, Signers: ids(n), Threshold: 1}.ToEntity()
	if err != nil {
		return fixtureFail(err)
	}
	resp, env, _, err := a.SendExecuteRaw(ctx, fmt.Sprintf("entity://%s/system/quorum", a.RemotePeerID()), "publish", params,
		&types.ResourceTarget{Targets: []string{qPath}})
	if err != nil {
		return fixtureFail(fmt.Errorf("quorum:publish: %w", err))
	}
	_, code, _, _ := extractStatusAndCode(env)
	if resp.Status != 409 || code != "quorum_chain_forked" {
		return FailCheck(fmt.Sprintf("forked: an initial quorum:publish answered %d %q; want 409 quorum_chain_forked (QUORUM §6.6, item 38)", resp.Status, code))
	}
	return PassCheck("forked: quorum:verify 200 {valid: false, signed_by: [], reason: quorum_chain_forked}; publish 409 quorum_chain_forked. Control: U1 alone valid, no reason")
}

func derefReason(r *string) string {
	if r == nil {
		return "(absent)"
	}
	return fmt.Sprintf("%q", *r)
}

// --- item 32 --------------------------------------------------------------

// chainOfThree builds Q = [S0] with U1 → [S1], U2 → [S2], U3 → [S3], each
// signed by the set before it.
func (q *qd11) chainOfThree() (hash.Hash, string, []multiSigSigner, []hash.Hash, error) {
	ks, err := q.keys(4)
	if err != nil {
		return hash.Hash{}, "", nil, nil, err
	}
	qID, qPath, err := q.quorum(ids(ks[0]), 1, "")
	if err != nil {
		return hash.Hash{}, "", nil, nil, err
	}
	var us []hash.Hash
	var prev *hash.Hash
	for i := 1; i <= 3; i++ {
		u, err := q.update(qID, ids(ks[i]), 1, prev, nil)
		if err != nil {
			return hash.Hash{}, "", nil, nil, err
		}
		if err := q.sign(u, ks[i-1]); err != nil {
			return hash.Hash{}, "", nil, nil, err
		}
		us = append(us, u)
		prev = &us[len(us)-1]
	}
	return qID, qPath, ks, us, nil
}

func qd12ChainOfThree(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	qID, qPath, s, _, err := q.chainOfThree()
	if err != nil {
		return fixtureFail(err)
	}
	if o := q.check(qID, qPath, "U1 → U2 → U3", "a successor with a live successor of its own is never live, so a filter on is_attestation_live alone drops every link but the last and falls back to the entity's set (item 32; TV-A4)",
		qd11Expect{"S3's statement", one(s[3]), true},
		qd11Expect{"S0's statement", one(s[0]), false},
		qd11Expect{"S1's statement", one(s[1]), false},
		qd11Expect{"S2's statement", one(s[2]), false}); o != nil {
		return *o
	}
	return PassCheck("a chain of three was walked to its head: S3's valid, S0's, S1's and S2's not")
}

func qd12RetiredSet(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	qID, qPath, s, us, err := q.chainOfThree()
	if err != nil {
		return fixtureFail(err)
	}
	rev, err := q.revocation(qID, us[1])
	if err != nil {
		return fixtureFail(err)
	}
	if err := q.sign(rev, s[2]); err != nil {
		return fixtureFail(err)
	}
	if o := q.check(qID, qPath, "S2, retired by U3, revokes U2", "a revoked link with a live branch above it is passed through, so a retired set's revocation changes nothing while a later set holds the quorum (item 32)",
		qd11Expect{"S3's statement", one(s[3]), true},
		qd11Expect{"S0's statement", one(s[0]), false}); o != nil {
		return *o
	}
	// The control runs on its own chain: on this one, S2's revocation of U2
	// is final (item 33) and counts once S3 hands back, which answers S1.
	q2ID, q2Path, s2, us2, err := q.chainOfThree()
	if err != nil {
		return fixtureFail(err)
	}
	rev2, err := q.revocation(q2ID, us2[2])
	if err != nil {
		return fixtureFail(err)
	}
	if err := q.sign(rev2, s2[3]); err != nil {
		return fixtureFail(err)
	}
	if o := q.check(q2ID, q2Path, "control, on its own chain: S3 revokes U3", "", qd11Expect{"S2's statement", one(s2[2]), true}, qd11Expect{"S3's statement", one(s2[3]), false}); o != nil {
		return *o
	}
	return PassCheck("a retired set's revocation left S3 holding the quorum; control: S3's handback restored S2")
}

// --- item 33 --------------------------------------------------------------

func qd12RevocationFinal(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	ks, err := q.keys(2)
	if err != nil {
		return fixtureFail(err)
	}
	f, n := ks[0], ks[1]
	qID, qPath, err := q.quorum(ids(f), 1, "")
	if err != nil {
		return fixtureFail(err)
	}
	u, err := q.update(qID, ids(n), 1, nil, nil)
	if err != nil {
		return fixtureFail(err)
	}
	if err := q.sign(u, f); err != nil {
		return fixtureFail(err)
	}
	r, err := q.revocation(qID, u)
	if err != nil {
		return fixtureFail(err)
	}
	if err := q.sign(r, n); err != nil {
		return fixtureFail(err)
	}
	if o := q.check(qID, qPath, "R, U revoked by N", "", qd11Expect{"F's statement", one(f), true}, qd11Expect{"N's statement", one(n), false}); o != nil {
		return *o
	}
	r2, err := q.revocation(qID, r)
	if err != nil {
		return fixtureFail(err)
	}
	if err := q.sign(r2, n); err != nil {
		return fixtureFail(err)
	}
	if o := q.check(qID, qPath, "then a revocation of R signed by N", "a quorum's revocation of its own event is final: no statement about it counts, so the set that handed control back cannot take it again (item 33)",
		qd11Expect{"F's statement", one(f), true}, qd11Expect{"N's statement", one(n), false}); o != nil {
		return *o
	}
	return PassCheck("a revocation of R by the set that made it changed nothing: F holds the quorum")
}

// --- item 36 --------------------------------------------------------------

func qd12ConfigureJunk(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	ks, err := q.keys(3)
	if err != nil {
		return fixtureFail(err)
	}
	m, good, junk := ks[0], ks[1], ks[2]
	idClient := identitysdk.NewClient(a)
	st, qRes, err := idClient.CreateQuorum(ctx, ids(m), 1, base)
	if err != nil || st != 200 {
		return fixtureFail(fmt.Errorf("create_quorum: status=%d err=%v", st, err))
	}
	if _, err := mintAndSignControllerCert(ctx, a, idClient, qRes.QuorumID, good.identity.ContentHash, one(m)); err != nil {
		return fixtureFail(fmt.Errorf("genuine controller cert: %w", err))
	}
	if _, err := mintAndSignControllerCert(ctx, a, idClient, qRes.QuorumID, junk.identity.ContentHash, nil); err != nil {
		return fixtureFail(fmt.Errorf("unsigned controller cert: %w", err))
	}
	cfgParams, err := types.IdentityConfigureRequestData{
		TrustsQuorum: qRes.QuorumID,
		ControllerGrants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"*"}},
			Resources:  types.CapabilityScope{Include: []string{"*"}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
		}},
	}.ToEntity()
	if err != nil {
		return fixtureFail(err)
	}
	resp, env, _, err := a.SendExecuteRaw(ctx, fmt.Sprintf("entity://%s/system/identity", a.RemotePeerID()), "configure",
		cfgParams, &types.ResourceTarget{Targets: []string{identity.PeerConfigPath}})
	if err != nil {
		return fixtureFail(fmt.Errorf("configure: %w", err))
	}
	if resp.Status != 200 {
		_, code, _, _ := extractStatusAndCode(env)
		return FailCheck(fmt.Sprintf("configure with a genuine and an unsigned controller cert answered %d %q; want 200 — an unverified cert is not a controller and is ignored, never fatal; 403 controller_invalid is retired (item 36)", resp.Status, code))
	}
	var res struct {
		Caps *[]hash.Hash `cbor:"local_peer_to_controller_caps"`
	}
	if _, err := decodeResultData(resp, &res); err != nil {
		return fixtureFail(fmt.Errorf("decode configure result: %w", err))
	}
	if res.Caps == nil || len(*res.Caps) != 1 {
		n := -1
		if res.Caps != nil {
			n = len(*res.Caps)
		}
		return FailCheck(fmt.Sprintf("configure answered 200 with %d caps; want 1, the genuine controller's — 2 is the unsigned cert counted as a controller", n))
	}
	return PassCheck("configure: 200 with one capability; the unsigned controller cert was ignored")
}

// --- item 39 --------------------------------------------------------------

func qd12ResolvedOnce(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	i1, c1, _, err := q.identity()
	if err != nil {
		return fixtureFail(err)
	}
	i2, c2, _, err := q.identity()
	if err != nil {
		return fixtureFail(err)
	}
	gID, gPath, err := q.quorum([]hash.Hash{i1, i2}, 2, types.SignerResolutionIdentityResolved)
	if err != nil {
		return fixtureFail(err)
	}
	if o := q.check(gID, gPath, "identity-resolved [I1, I2], K = 2", "a K-of-N check handed a resolved set that resolves it again asks for the controller of a controller and drops every slot (item 39)",
		qd11Expect{"both members' controllers", []multiSigSigner{c1, c2}, true},
		qd11Expect{"one member's controller (control)", one(c1), false}); o != nil {
		return *o
	}
	return PassCheck("quorum:verify over an identity-resolved quorum: K controllers valid; K − 1 not valid")
}
