package validate

import (
	"context"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/identity"
	identitysdk "go.entitychurch.org/entity-core-go/ext/identity/sdk"
)

// The post-0.8.3.30 C extension companion DRAFT 10 §4, two rows over a
// quorum's controller cert, each with one answer:
//
//   - a quorum's statement verifies by default (item 26): attestation:verify,
//     nothing passed, over a controller cert whose attesting is a 2-of-3
//     quorum, with 2 of its members' signatures → valid; control: a cert of
//     another quorum of the same founders with 1 signature → not valid. The
//     third arm (no verifier registered → not valid) cannot be driven over
//     the wire, because no client can unregister QUORUM; it is in-process at
//     each seat (go: TestCompanionD10_AQuorumsStatementVerifiesByDefault).
//   - the quorum row's configure (item 28): R the quorum's ONLY controller,
//     revoked by the quorum with 2 signatures → configure answers 200 with
//     caps: [] (zero live controllers is not an error); control: 1
//     signature → 200 with one cap.

const (
	rowQuorumStatementVerifiesByDefault = "quorum_statement_verifies_by_default"
	rowQuorumRevocationSoleConfigure    = "quorum_revocation_counts_configure_sole_controller"
)

type qsoleObservation struct {
	verifyK      bool
	verifyKCode  string
	verifyK1     bool
	verifyK1Code string

	cfgPreErr string
	cfgStatus uint
	cfgCode   string
	cfgCaps   int
	cfgNilCap bool
}

func addQuorumSoleController(r *CheckRunner, ctx context.Context, a *PeerClient, suffix string) {
	r.Declare(rowQuorumStatementVerifiesByDefault, "EXTENSION-ATTESTATION §4.1, §6.4 as amended by the post-0.8.3.30 C extension companion DRAFT 10 item 26 — attestation:verify, nothing passed, over a controller cert attested by a 2-of-3 quorum with 2 of its members' signatures → valid; control: a cert attested by a second 2-of-3 quorum of the same founders with 1 signature → not valid. No verifier registered → not valid is in-process at each seat")
	r.Declare(rowQuorumRevocationSoleConfigure, "IDENTITY §6.0a as amended by the post-0.8.3.30 C extension companion DRAFT 10 item 28, with its §4 row a quorum's revocation counts at every reader — R, the 2-of-3 quorum's only controller cert, revoked by the quorum with 2 signatures: configure answers 200 with caps: []; control: 1 signature → 200 with one cap")

	var (
		built            bool
		revoked, control *qsoleObservation
		buildErr         error
	)
	fixtures := func() (*qsoleObservation, *qsoleObservation, error) {
		if !built {
			built = true
			revoked, buildErr = runQuorumSoleFixture(ctx, a, suffix+"-k", 2)
			if buildErr == nil {
				control, buildErr = runQuorumSoleFixture(ctx, a, suffix+"-k1", 1)
			}
		}
		return revoked, control, buildErr
	}

	r.Run(rowQuorumStatementVerifiesByDefault, func() CheckOutcome {
		rev, _, err := fixtures()
		if err != nil {
			return FailCheck("fixture: " + err.Error())
		}
		if !rev.verifyK {
			return FailCheck(fmt.Sprintf("attestation:verify over a quorum's controller cert with K of its members' signatures answered not valid (%q); want valid — the default verifies a quorum's statement K-of-N (companion DRAFT 10 item 26), not single-sig as the quorum's own key", rev.verifyKCode))
		}
		if rev.verifyK1 {
			return FailCheck("control: attestation:verify over a quorum's cert with K − 1 signatures answered valid; want not valid")
		}
		return PassCheck(fmt.Sprintf("attestation:verify: a quorum's cert with K signatures valid; K − 1 not valid (%q)", rev.verifyK1Code))
	})

	r.Run(rowQuorumRevocationSoleConfigure, func() CheckOutcome {
		rev, ctl, err := fixtures()
		if err != nil {
			return FailCheck("fixture: " + err.Error())
		}
		for _, o := range []*qsoleObservation{rev, ctl} {
			if o.cfgPreErr != "" {
				return FailCheck(o.cfgPreErr + " — with R live and the quorum's only controller")
			}
		}
		if rev.cfgStatus != 200 || rev.cfgCaps != 0 || rev.cfgNilCap {
			return FailCheck(fmt.Sprintf(
				"after a K-of-N revocation of R, the quorum's only controller, configure answered %d %q with %d caps (caps absent=%v); want 200 with caps: [] — zero live controllers is not an error (companion DRAFT 10 item 28). 403 controller_invalid is R counted live by liveness and refused by a second path; 404 names a code the text does not",
				rev.cfgStatus, rev.cfgCode, rev.cfgCaps, rev.cfgNilCap))
		}
		if ctl.cfgStatus != 200 || ctl.cfgCaps != 1 {
			return FailCheck(fmt.Sprintf("control: after a K−1 revocation of R, configure answered %d %q with %d caps; want 200 with 1 cap (R live)",
				ctl.cfgStatus, ctl.cfgCode, ctl.cfgCaps))
		}
		return PassCheck("configure: the quorum's only controller revoked K-of-N → 200, caps: []; control K−1 → 200, 1 cap")
	})
}

// runQuorumSoleFixture builds a 2-of-3 quorum Q with one controller cert R,
// measures attestation:verify over R (K signatures) and over a cert of a
// second quorum Q' with 1 signature, then has Q revoke R with `sigs`
// signatures and measures configure.
func runQuorumSoleFixture(ctx context.Context, a *PeerClient, suffix string, sigs int) (*qsoleObservation, error) {
	obs := &qsoleObservation{}
	base := "validate/qsole/" + suffix

	founders, err := makeNAuxSigners(3)
	if err != nil {
		return nil, fmt.Errorf("create founders: %w", err)
	}
	for i, f := range founders {
		if _, err := a.TreePut(ctx, fmt.Sprintf("%s/founder-%d-identity", base, i), f.identity); err != nil {
			return nil, fmt.Errorf("stage founder %d: %w", i, err)
		}
	}
	ctrls, err := makeNAuxSigners(2)
	if err != nil {
		return nil, fmt.Errorf("create controllers: %w", err)
	}
	for i, c := range ctrls {
		if _, err := a.TreePut(ctx, fmt.Sprintf("%s/controller-%d-identity", base, i), c.identity); err != nil {
			return nil, fmt.Errorf("stage controller %d: %w", i, err)
		}
	}
	members := []hash.Hash{founders[0].identity.ContentHash, founders[1].identity.ContentHash, founders[2].identity.ContentHash}
	idClient := identitysdk.NewClient(a)
	st, qRes, err := idClient.CreateQuorum(ctx, members, 2, "qsole-"+suffix)
	if err != nil || st != 200 {
		return nil, fmt.Errorf("create_quorum: status=%d err=%v", st, err)
	}
	st, q2Res, err := idClient.CreateQuorum(ctx, members, 2, "qsole-short-"+suffix)
	if err != nil || st != 200 {
		return nil, fmt.Errorf("create_quorum (K−1 control): status=%d err=%v", st, err)
	}

	certR, err := mintAndSignControllerCert(ctx, a, idClient, qRes.QuorumID, ctrls[0].identity.ContentHash, founders[:2])
	if err != nil {
		return nil, fmt.Errorf("controller cert R: %w", err)
	}
	short, err := mintAndSignControllerCert(ctx, a, idClient, q2Res.QuorumID, ctrls[1].identity.ContentHash, founders[:1])
	if err != nil {
		return nil, fmt.Errorf("K−1 control cert: %w", err)
	}
	if obs.verifyK, obs.verifyKCode, err = qsoleVerify(ctx, a, certR); err != nil {
		return nil, err
	}
	if obs.verifyK1, obs.verifyK1Code, err = qsoleVerify(ctx, a, short); err != nil {
		return nil, err
	}

	cfgReq := types.IdentityConfigureRequestData{
		TrustsQuorum: qRes.QuorumID,
		ControllerGrants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"*"}},
			Resources:  types.CapabilityScope{Include: []string{"*"}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
		}},
	}
	// The verify row is measured already; a configure that fails here is
	// recorded for the configure row and does not discard it.
	if st, res, err := idClient.Configure(ctx, cfgReq); err != nil || st != 200 || len(res.LocalPeerToControllerCaps) != 1 {
		obs.cfgPreErr = fmt.Sprintf("configure before the revocation: status=%d caps=%d err=%v (want 200, 1)", st, len(res.LocalPeerToControllerCaps), err)
		return obs, nil
	}

	st, revRes, err := idClient.RevokeAttestationBy(ctx, certR, "the quorum's only controller", qRes.QuorumID, carry(founders[:sigs]...)...)
	if err != nil || !fixtureCreated(st, revRes.RevocationHash) {
		return nil, fmt.Errorf("revoke_attestation: status=%d err=%v", st, err)
	}
	if err := signAttestationKofN(ctx, a, revRes.RevocationHash, founders[:sigs]); err != nil {
		return nil, fmt.Errorf("sign revocation: %w", err)
	}

	cfgParams, err := cfgReq.ToEntity()
	if err != nil {
		return nil, fmt.Errorf("encode configure: %w", err)
	}
	resp, env, _, err := a.SendExecuteRaw(ctx, fmt.Sprintf("entity://%s/system/identity", a.RemotePeerID()), "configure",
		cfgParams, &types.ResourceTarget{Targets: []string{identity.PeerConfigPath}})
	if err != nil {
		return nil, fmt.Errorf("configure after the revocation: %w", err)
	}
	obs.cfgStatus = resp.Status
	if resp.Status == 200 {
		var res struct {
			Caps *[]hash.Hash `cbor:"local_peer_to_controller_caps"`
		}
		if _, err := decodeResultData(resp, &res); err != nil {
			return nil, fmt.Errorf("decode configure result: %w", err)
		}
		obs.cfgNilCap = res.Caps == nil
		if res.Caps != nil {
			obs.cfgCaps = len(*res.Caps)
		}
	} else {
		_, obs.cfgCode, _, _ = extractStatusAndCode(env)
	}
	return obs, nil
}

func qsoleVerify(ctx context.Context, a *PeerClient, att hash.Hash) (bool, string, error) {
	params, err := types.AttestationVerifyRequestData{AttestationHash: att}.ToEntity()
	if err != nil {
		return false, "", err
	}
	resp, env, _, err := a.SendExecuteRaw(ctx, fmt.Sprintf("entity://%s/system/attestation", a.RemotePeerID()), "verify", params, nil)
	if err != nil {
		return false, "", fmt.Errorf("attestation:verify: %w", err)
	}
	if resp.Status != 200 {
		_, code, _, _ := extractStatusAndCode(env)
		return false, fmt.Sprintf("%d %s", resp.Status, code), nil
	}
	var vr types.AttestationVerifyResultData
	if _, err := decodeResultData(resp, &vr); err != nil {
		return false, "", fmt.Errorf("decode attestation:verify: %w", err)
	}
	return vr.Valid, vr.Reason, nil
}
