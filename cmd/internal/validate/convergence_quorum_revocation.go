package validate

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/identity"
	identitysdk "go.entitychurch.org/entity-core-go/ext/identity/sdk"
	"go.entitychurch.org/entity-core-go/ext/role"
	rolesdk "go.entitychurch.org/entity-core-go/ext/role/sdk"
)

// The companion's §4 row "A quorum's revocation counts at every reader"
// (PROPOSAL-A-READER-THAT-DOES-NOT-FIND-A-SIGNATURE-ASKS-FOR-IT-AND-THE-
// VERIFIER-IS-THE-SIGNER-S-KEY-TYPE, items 15 and 18): a controller cert
// attested by a quorum of threshold K, revoked by that quorum with K of its
// members' signatures, is not live — and every reader that relies on it
// refuses it on liveness alone. Each reader is driven, because a reader that
// asks again through a second path fails closed for the wrong reason and
// hides a liveness that says live. Control: K−1 signatures → live, and every
// reader accepts it.
//
// The fixture gives every reader exactly ONE right answer, never "either of
// two". The quorum Q (2-of-3) attests two controllers: R, the one revoked,
// and S, which stays live. R is whichever cert has the LOWER content_hash,
// so under the §3.2 tie-break a walk that still counts R as live returns R.
//
//   - configure (IDENTITY §6.1): phase 2 enumerates S alone, phase 3
//     verifies S, phase 4 issues one cap → 200 with exactly one cap. A
//     configure whose liveness keeps R enumerates it, and phase 3 refuses
//     it as authority-revoked → 403 controller_invalid: the second path.
//     Control → 200 with two caps.
//   - the walk to the current controller (IDENTITY §3.6
//     walk_cert_chain_to_current_controller, driven through §6.1's
//     identity-resolved resolver by QUORUM §6.4 :verify on a group quorum G
//     = identity-resolved [Q], threshold 1): the walk returns S, so a
//     statement signed by S's key verifies and one signed by R's does not.
//     Control: the walk returns R, and the answers swap. Both are 200
//     `{valid}` results — the wire shape §6.4 defines — so no seat's
//     unspecified resolver-failure envelope is asserted.
//   - role recognition (ROLE §5.1 recognize-on-attestation): an agent cert
//     under R does not reach a live controller under trusts_quorum → the
//     connecting agent gets the fallback grant, not default_role's.
//     Control → default_role's grant. Needs a peer that gates unknown peers
//     (pass 7b's posture); under open access it skips, as the TV-RV-2.7 rows
//     do.
//
// The readers run after the revocation, against a peer-config written by a
// configure that ran while R was live, so recognition reads the quorum the
// fixture made. Each fixture uses its own quorum, controllers, agent and
// group quorums: nothing one leaves behind is read by the other. No signer
// set of G is computed before its fixture's revocation; G' is the same group
// shape whose set IS computed before it (companion DRAFT 10 item 27, a
// resolved signer set is not cached), and must answer as G does.

type qrevObservation struct {
	sigs     int
	quorumID hash.Hash
	certR    hash.Hash
	certS    hash.Hash

	cfgStatus uint
	cfgCode   string
	cfgCaps   int

	walkErr     string
	walkRStatus uint
	walkRCode   string
	walkRValid  bool
	walkSStatus uint
	walkSCode   string
	walkSValid  bool

	primeErr      string
	primedErr     string
	primedRStatus uint
	primedRValid  bool
	primedSStatus uint
	primedSValid  bool

	recogSkip   string
	recogErr    string
	recogGuest  bool
	recogGrants int
}

func addQuorumRevocationCountsAtEveryReader(r *CheckRunner, ctx context.Context, a *PeerClient, suffix string) {
	r.Declare("quorum_revocation_counts_configure", "IDENTITY §6.1 as amended by the post-0.8.3.30 C extension companion DRAFT 3 items 15 and 18 — a controller cert R revoked by its 2-of-3 quorum with 2 signatures, beside a live S: configure answers 200 with one cap (phase 2 enumerates S alone); control: 1 signature → 200 with two caps")
	r.Declare("quorum_revocation_counts_walk_to_current_controller", "IDENTITY §3.6 walk_cert_chain_to_current_controller as amended by the post-0.8.3.30 C extension companion DRAFT 3 items 15 and 18 — R, the lower-hash controller, revoked by its 2-of-3 quorum with 2 signatures: quorum:verify on an identity-resolved group over the quorum verifies S's statement and not R's; control: 1 signature → R's and not S's")
	r.Declare("quorum_resolved_signer_set_is_not_cached", "EXTENSION-QUORUM §4.2.1 as amended by the post-0.8.3.30 C extension companion DRAFT 10 item 27 — an identity-resolved group G' over Q whose signer set is computed while R is live (R's statement verifies); R then revoked by its 2-of-3 quorum with 2 signatures: quorum:verify on G' verifies S's statement and not R's, as on a group never computed before; control: 1 signature → R's and not S's")
	r.Declare("quorum_revocation_counts_role_recognition", "ROLE §5.1 recognize-on-attestation as amended by the post-0.8.3.30 C extension companion DRAFT 3 item 15 — an agent under controller R, R revoked by its 2-of-3 quorum with 2 signatures: the agent is not recognized; control: 1 signature → recognized")

	var (
		built            bool
		revoked, control *qrevObservation
		buildErr         error
	)
	fixtures := func() (*qrevObservation, *qrevObservation, error) {
		if !built {
			built = true
			revoked, buildErr = runQuorumRevocationFixture(ctx, a, suffix+"-k", 2)
			if buildErr == nil {
				control, buildErr = runQuorumRevocationFixture(ctx, a, suffix+"-k1", 1)
			}
		}
		return revoked, control, buildErr
	}

	r.Run("quorum_revocation_counts_configure", func() CheckOutcome {
		rev, ctl, err := fixtures()
		if err != nil {
			return FailCheck("fixture: " + err.Error())
		}
		if rev.cfgStatus != 200 || rev.cfgCaps != 1 {
			return FailCheck(fmt.Sprintf(
				"after a K-of-N (2 of 3) revocation of controller cert R %s, configure answered %d %q with %d caps; want 200 with exactly 1 cap (S %s alone is live). "+
					"403 controller_invalid is R counted live by liveness and refused by a second path; 404 or zero caps is S lost",
				rev.certR, rev.cfgStatus, rev.cfgCode, rev.cfgCaps, rev.certS))
		}
		if ctl.cfgStatus != 200 || ctl.cfgCaps != 2 {
			return FailCheck(fmt.Sprintf(
				"control: after a K−1 (1 of 3) revocation of R %s, configure answered %d %q with %d caps; want 200 with 2 caps (R and S both live)",
				ctl.certR, ctl.cfgStatus, ctl.cfgCode, ctl.cfgCaps))
		}
		return PassCheck("configure: quorum-revoked R not enumerated (200, 1 cap — S); control K−1: 200, 2 caps")
	})

	r.Run("quorum_revocation_counts_walk_to_current_controller", func() CheckOutcome {
		rev, ctl, err := fixtures()
		if err != nil {
			return FailCheck("fixture: " + err.Error())
		}
		if rev.walkErr != "" {
			return FailCheck("walk fixture: " + rev.walkErr)
		}
		if ctl.walkErr != "" {
			return FailCheck("control walk fixture: " + ctl.walkErr)
		}
		if rev.walkRStatus != 200 || rev.walkSStatus != 200 {
			return FailCheck(fmt.Sprintf("quorum:verify on the identity-resolved group answered R-statement %d %q, S-statement %d %q; want 200 {valid} for both",
				rev.walkRStatus, rev.walkRCode, rev.walkSStatus, rev.walkSCode))
		}
		if rev.walkRValid || !rev.walkSValid {
			return FailCheck(fmt.Sprintf(
				"after a K-of-N revocation of R, the walk to Q's current controller is still R: a statement signed by R valid=%v (want false), by S valid=%v (want true) — the revocation is not counted by the walk's liveness",
				rev.walkRValid, rev.walkSValid))
		}
		if ctl.walkRStatus != 200 || ctl.walkSStatus != 200 {
			return FailCheck(fmt.Sprintf("control: quorum:verify answered R-statement %d %q, S-statement %d %q; want 200 {valid} for both",
				ctl.walkRStatus, ctl.walkRCode, ctl.walkSStatus, ctl.walkSCode))
		}
		if !ctl.walkRValid || ctl.walkSValid {
			return FailCheck(fmt.Sprintf(
				"control: after a K−1 revocation R is live and has the lower content_hash, so the walk returns R; got R-statement valid=%v (want true), S-statement valid=%v (want false)",
				ctl.walkRValid, ctl.walkSValid))
		}
		return PassCheck("walk to the current controller: after the quorum's revocation it returns S (R-signed invalid, S-signed valid); control K−1 returns R (swapped)")
	})

	r.Run("quorum_resolved_signer_set_is_not_cached", func() CheckOutcome {
		rev, ctl, err := fixtures()
		if err != nil {
			return FailCheck("fixture: " + err.Error())
		}
		for _, o := range []*qrevObservation{rev, ctl} {
			if o.primeErr != "" {
				return FailCheck(fmt.Sprintf("priming G' (sigs=%d): %s — the group does not resolve to the live lower-hash controller before any revocation, so what it caches cannot be measured", o.sigs, o.primeErr))
			}
		}
		if rev.primedErr != "" {
			return FailCheck("primed group: " + rev.primedErr)
		}
		if ctl.primedErr != "" {
			return FailCheck("control primed group: " + ctl.primedErr)
		}
		if rev.primedRStatus != 200 || rev.primedSStatus != 200 || ctl.primedRStatus != 200 || ctl.primedSStatus != 200 {
			return FailCheck(fmt.Sprintf("quorum:verify on the primed group answered R %d, S %d (control R %d, S %d); want 200 {valid} for all",
				rev.primedRStatus, rev.primedSStatus, ctl.primedRStatus, ctl.primedSStatus))
		}
		if rev.primedRValid || !rev.primedSValid {
			return FailCheck(fmt.Sprintf(
				"after a K-of-N revocation of R, the group whose signer set was computed while R was live still resolves to R: R-signed valid=%v (want false), S-signed valid=%v (want true) — the resolved set is cached, and no QUORUM §4.2.1 trigger sees a member's revocation",
				rev.primedRValid, rev.primedSValid))
		}
		if !ctl.primedRValid || ctl.primedSValid {
			return FailCheck(fmt.Sprintf(
				"control: after a K−1 revocation R is live and the primed group resolves to R; got R-signed valid=%v (want true), S-signed valid=%v (want false)",
				ctl.primedRValid, ctl.primedSValid))
		}
		return PassCheck("a group whose signer set was computed while R was live: after the quorum's revocation it resolves to S; control K−1 to R")
	})

	r.Run("quorum_revocation_counts_role_recognition", func() CheckOutcome {
		rev, ctl, err := fixtures()
		if err != nil {
			return FailCheck("fixture: " + err.Error())
		}
		if rev.recogSkip != "" {
			return SkipCheck(rev.recogSkip)
		}
		if rev.recogErr != "" {
			return FailCheck("recognition: " + rev.recogErr)
		}
		if ctl.recogErr != "" {
			return FailCheck("control recognition: " + ctl.recogErr)
		}
		if rev.recogGuest {
			return FailCheck(fmt.Sprintf(
				"after a K-of-N revocation of controller cert R %s, an agent under R was RECOGNIZED (default_role grant) — role recognition still counts R live",
				rev.certR))
		}
		if !ctl.recogGuest {
			return FailCheck(fmt.Sprintf(
				"control: after a K−1 revocation R is live, but the agent under R got %d fallback grant(s), not default_role's — recognition does not hold for a live controller, so the revoked half proves nothing",
				ctl.recogGrants))
		}
		return PassCheck(fmt.Sprintf("role recognition: agent under quorum-revoked R not recognized (%d fallback grant(s)); control K−1: recognized", rev.recogGrants))
	})
}

// runQuorumRevocationFixture builds one fixture and measures every reader
// after R's revocation is signed by `sigs` of Q's three founders (Q is 2-of-3:
// 2 revokes, 1 does not). An error is a setup failure; reader answers are
// recorded, never judged, here.
func runQuorumRevocationFixture(ctx context.Context, a *PeerClient, suffix string, sigs int) (*qrevObservation, error) {
	obs := &qrevObservation{sigs: sigs}
	base := "validate/qrev/" + suffix
	ctxName := base + "/role"
	const roleName = "guest"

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

	idClient := identitysdk.NewClient(a)
	st, qRes, err := idClient.CreateQuorum(ctx, []hash.Hash{
		founders[0].identity.ContentHash, founders[1].identity.ContentHash, founders[2].identity.ContentHash,
	}, 2, "qrev-"+suffix)
	if err != nil || st != 200 {
		return nil, fmt.Errorf("create_quorum: status=%d err=%v", st, err)
	}
	obs.quorumID = qRes.QuorumID
	kOfN := []multiSigSigner{founders[0], founders[1]}

	certs := make([]hash.Hash, 2)
	for i, c := range ctrls {
		h, err := mintAndSignControllerCert(ctx, a, idClient, qRes.QuorumID, c.identity.ContentHash, kOfN)
		if err != nil {
			return nil, fmt.Errorf("controller cert %d: %w", i, err)
		}
		certs[i] = h
	}
	// R is the cert with the lower content_hash (§3.2 tie-break): a walk that
	// still counts R live returns R, never S.
	ri, si := 0, 1
	if bytes.Compare(certs[1].Bytes(), certs[0].Bytes()) < 0 {
		ri, si = 1, 0
	}
	ctrlR, ctrlS := ctrls[ri], ctrls[si]
	obs.certR, obs.certS = certs[ri], certs[si]

	cfgReq := types.IdentityConfigureRequestData{
		TrustsQuorum: qRes.QuorumID,
		ControllerGrants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"*"}},
			Resources:  types.CapabilityScope{Include: []string{"*"}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
		}},
	}
	// Sanity, while R is live: both controllers enumerate. This also writes
	// the peer-config recognition reads.
	if st, res, err := idClient.Configure(ctx, cfgReq); err != nil || st != 200 || len(res.LocalPeerToControllerCaps) != 2 {
		return nil, fmt.Errorf("configure before the revocation: status=%d caps=%d err=%v (want 200, 2)", st, len(res.LocalPeerToControllerCaps), err)
	}

	// Recognition setup: default_role in this fixture's context, the policy,
	// and an agent cert for a fresh keypair under R.
	guestGrants := []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"shared/" + ctxName + "/*"}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
	}}
	if st, _, err := rolesdk.NewClient(a).Define(ctx, ctxName, roleName, guestGrants, nil); err != nil || st != 200 {
		return nil, fmt.Errorf("role:define %s: status=%d err=%v", roleName, st, err)
	}
	policyEnt, err := types.RoleInitialGrantPolicyData{
		UnknownPeer:      types.InitialGrantModeRecognizeOnAttest,
		DefaultRole:      roleName,
		DefaultContext:   ctxName,
		IdentityRequired: true,
	}.ToEntity()
	if err != nil {
		return nil, fmt.Errorf("encode policy: %w", err)
	}
	if _, err := a.TreePut(ctx, role.InitialGrantPolicyPath(), policyEnt); err != nil {
		return nil, fmt.Errorf("bind policy: %w", err)
	}
	agentKp, err := crypto.Generate()
	if err != nil {
		return nil, fmt.Errorf("create agent keypair: %w", err)
	}
	agentID, err := agentKp.IdentityEntity()
	if err != nil {
		return nil, fmt.Errorf("create agent identity: %w", err)
	}
	if _, err := a.TreePut(ctx, base+"/agent-identity", agentID); err != nil {
		return nil, fmt.Errorf("stage agent identity: %w", err)
	}
	agentProps, err := types.EncodeProperties(types.IdentityCertProperties{
		Kind: types.KindIdentityCert, Function: types.FunctionAgent, Mode: types.ModeInternal,
	})
	if err != nil {
		return nil, fmt.Errorf("encode agent-cert props: %w", err)
	}
	st, agentRes, err := idClient.CreateAttestation(ctx, types.AttestationData{
		Attesting: ctrlR.identity.ContentHash, Attested: agentID.ContentHash, Properties: agentProps,
	}, carry(ctrlR)...)
	if err != nil || !fixtureCreated(st, agentRes.AttestationHash) {
		return nil, fmt.Errorf("create agent cert: status=%d err=%v", st, err)
	}
	if err := signAttestationKofN(ctx, a, agentRes.AttestationHash, []multiSigSigner{ctrlR}); err != nil {
		return nil, fmt.Errorf("sign agent cert by R: %w", err)
	}

	// A second group G' over Q whose signer set is computed now, while R is
	// live (companion DRAFT 10 item 27): R, the lower hash, is its
	// controller, so R's statement verifies.
	// Recorded, never fatal: the cache row alone judges it, and the other
	// readers are measured whatever G' answered.
	primedID, primedPath, err := qrevGroup(ctx, a, base+"/primed", qRes.QuorumID)
	if err != nil {
		obs.primeErr = "create G': " + err.Error()
	} else if st, code, valid, err := qrevVerifyOn(ctx, a, base, "prime", ctrlR, primedID, primedPath); err != nil || st != 200 || !valid {
		obs.primeErr = fmt.Sprintf("before the revocation, R live and the lower hash, R's statement on G' answered %d %q valid=%v (%v); want 200 valid", st, code, valid, err)
	}

	// The revocation: Q revokes R's cert, signed by `sigs` founders.
	st, revRes, err := idClient.RevokeAttestationBy(ctx, obs.certR, "quorum revocation counts at every reader", qRes.QuorumID, carry(founders[:sigs]...)...)
	if err != nil || !fixtureCreated(st, revRes.RevocationHash) {
		return nil, fmt.Errorf("revoke_attestation: status=%d err=%v", st, err)
	}
	if err := signAttestationKofN(ctx, a, revRes.RevocationHash, founders[:sigs]); err != nil {
		return nil, fmt.Errorf("sign revocation: %w", err)
	}

	// Reader 1 — role recognition.
	obs.recogSkip, obs.recogErr, obs.recogGuest, obs.recogGrants = qrevRecognition(ctx, a, agentKp, guestGrants)

	// Reader 2 — the walk to the current controller, through an
	// identity-resolved group quorum over Q.
	qrevWalk(ctx, a, base, obs, ctrlR, ctrlS)

	// Reader 2b — the primed group.
	if obs.primeErr == "" {
		qrevPrimed(ctx, a, base, obs, primedID, primedPath, ctrlR, ctrlS)
	}

	// Reader 3 — configure.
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
		var res types.IdentityConfigureResultData
		if _, err := decodeResultData(resp, &res); err != nil {
			return nil, fmt.Errorf("decode configure result: %w", err)
		}
		obs.cfgCaps = len(res.LocalPeerToControllerCaps)
	} else {
		_, obs.cfgCode, _, _ = extractStatusAndCode(env)
	}
	return obs, nil
}

func qrevRecognition(ctx context.Context, a *PeerClient, agentKp crypto.Keypair, guestGrants []types.GrantEntry) (skip, errMsg string, guest bool, n int) {
	// Same posture guard as the TV-RV-2.7 rows: a peer that hands an
	// unrecognized keypair open access cannot show recognition on the wire.
	probeKp, err := crypto.Generate()
	if err != nil {
		return "", "probe keypair: " + err.Error(), false, 0
	}
	probe, err := connectAsKeypair(ctx, a.Addr(), probeKp)
	if err != nil {
		return "", "probe handshake: " + err.Error(), false, 0
	}
	open := grantsAreOpenAccess(probe.Grants())
	probe.Close()
	if open {
		return "peer grants unknown peers open access; recognition is unobservable on the wire here — scored under a gating posture (validate-complete.sh pass 7b)", "", false, 0
	}
	c, err := connectAsKeypair(ctx, a.Addr(), agentKp)
	if err != nil {
		return "", "agent handshake: " + err.Error(), false, 0
	}
	defer c.Close()
	g := c.Grants()
	return "", "", grantsMatchGuest(g, guestGrants), len(g)
}

// qrevGroup creates an identity-resolved group quorum G = [Q], threshold 1.
func qrevGroup(ctx context.Context, a *PeerClient, base string, quorumID hash.Hash) (hash.Hash, string, error) {
	qURI := fmt.Sprintf("entity://%s/system/quorum", a.RemotePeerID())
	g := types.QuorumData{
		Signers:          []hash.Hash{quorumID},
		Threshold:        1,
		SignerResolution: types.SignerResolutionIdentityResolved,
		Name:             "qrev-group-" + base,
	}
	gEnt, err := g.ToEntity()
	if err != nil {
		return hash.Hash{}, "", fmt.Errorf("encode group quorum: %w", err)
	}
	gPath := "system/quorum/" + hex.EncodeToString(gEnt.ContentHash.Bytes())
	params, err := types.QuorumCreateRequestData{QuorumData: g}.ToEntity()
	if err != nil {
		return hash.Hash{}, "", fmt.Errorf("encode quorum:create: %w", err)
	}
	resp, env, _, err := a.SendExecuteRaw(ctx, qURI, "create", params, &types.ResourceTarget{Targets: []string{gPath}})
	if err != nil {
		return hash.Hash{}, "", fmt.Errorf("quorum:create: %w", err)
	}
	if resp.Status != 200 {
		_, code, _, _ := extractStatusAndCode(env)
		return hash.Hash{}, "", fmt.Errorf("quorum:create (identity-resolved group) answered %d %q", resp.Status, code)
	}
	var cres types.QuorumCreateResultData
	if _, err := decodeResultData(resp, &cres); err != nil {
		return hash.Hash{}, "", fmt.Errorf("decode quorum:create: %w", err)
	}
	return cres.QuorumID, gPath, nil
}

// qrevVerifyOn is quorum:verify on group G of a fresh statement signed by
// signer's key alone.
func qrevVerifyOn(ctx context.Context, a *PeerClient, base, tag string, signer multiSigSigner, gID hash.Hash, gPath string) (uint, string, bool, error) {
	qURI := fmt.Sprintf("entity://%s/system/quorum", a.RemotePeerID())
	_, stmt, err := makeAuxSigner()
	if err != nil {
		return 0, "", false, err
	}
	if _, err := a.TreePut(ctx, base+"/statement-"+tag, stmt); err != nil {
		return 0, "", false, fmt.Errorf("stage statement %s: %w", tag, err)
	}
	if err := signAttestationKofN(ctx, a, stmt.ContentHash, []multiSigSigner{signer}); err != nil {
		return 0, "", false, fmt.Errorf("sign statement %s: %w", tag, err)
	}
	vp, err := types.QuorumVerifyRequestData{EntityHash: stmt.ContentHash, QuorumID: gID}.ToEntity()
	if err != nil {
		return 0, "", false, err
	}
	resp, env, _, err := a.SendExecuteRaw(ctx, qURI, "verify", vp, &types.ResourceTarget{Targets: []string{gPath}})
	if err != nil {
		return 0, "", false, fmt.Errorf("quorum:verify %s: %w", tag, err)
	}
	if resp.Status != 200 {
		_, code, _, _ := extractStatusAndCode(env)
		return resp.Status, code, false, nil
	}
	var vr types.QuorumVerifyResultData
	if _, err := decodeResultData(resp, &vr); err != nil {
		return 200, "", false, fmt.Errorf("decode quorum:verify %s: %w", tag, err)
	}
	return 200, "", vr.Valid, nil
}

func qrevWalk(ctx context.Context, a *PeerClient, base string, obs *qrevObservation, ctrlR, ctrlS multiSigSigner) {
	gID, gPath, err := qrevGroup(ctx, a, base, obs.quorumID)
	if err != nil {
		obs.walkErr = err.Error()
		return
	}
	if obs.walkRStatus, obs.walkRCode, obs.walkRValid, err = qrevVerifyOn(ctx, a, base, "r", ctrlR, gID, gPath); err != nil {
		obs.walkErr = err.Error()
		return
	}
	if obs.walkSStatus, obs.walkSCode, obs.walkSValid, err = qrevVerifyOn(ctx, a, base, "s", ctrlS, gID, gPath); err != nil {
		obs.walkErr = err.Error()
	}
}

// qrevPrimed observes, after the revocation, the group G' whose signer set
// was computed before it (companion DRAFT 10 item 27).
func qrevPrimed(ctx context.Context, a *PeerClient, base string, obs *qrevObservation, gID hash.Hash, gPath string, ctrlR, ctrlS multiSigSigner) {
	var err error
	if obs.primedRStatus, _, obs.primedRValid, err = qrevVerifyOn(ctx, a, base, "primed-r", ctrlR, gID, gPath); err != nil {
		obs.primedErr = err.Error()
		return
	}
	if obs.primedSStatus, _, obs.primedSValid, err = qrevVerifyOn(ctx, a, base, "primed-s", ctrlS, gID, gPath); err != nil {
		obs.primedErr = err.Error()
	}
}
