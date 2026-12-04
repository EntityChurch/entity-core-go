package validate

import (
	"context"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	identitysdk "go.entitychurch.org/entity-core-go/ext/identity/sdk"
	"go.entitychurch.org/entity-core-go/ext/role"
	rolesdk "go.entitychurch.org/entity-core-go/ext/role/sdk"
)

// recognize-on-attestation with identity_required counts a cert only if it
// verifies (ROLE §4.7: an agent cert "signed by an identity the local peer
// recognizes"; companion DRAFT 3 item 15). go recognized a connecting peer
// on two unsigned certs through b064d0d: its recognition read liveness and
// a field, and liveness never verifies a statement's own signature.
//
//   - an unsigned agent cert under a genuine controller → not recognized;
//     control: signed by the controller → recognized
//   - an unsigned controller cert from the trusted quorum naming X, with an
//     agent cert X signed → not recognized; control: the controller cert
//     signed by the quorum → recognized
//
// It rewrites peer-config and the initial-grant policy, like the
// quorum-revocation row, so it runs after the rows that read them.

const rowRoleRecognitionSigned = "role_recognition_counts_only_signed_certs"

func addRoleRecognitionSigned(r *CheckRunner, ctx context.Context, a *PeerClient, suffix string) {
	r.Declare(rowRoleRecognitionSigned, "EXTENSION-ROLE §4.7 recognize-on-attestation with the post-0.8.3.30 C extension companion DRAFT 3 item 15 (a statement counts only if verified) — identity_required; an unsigned agent cert under a genuine controller, and an unsigned controller cert from the trusted quorum under an agent cert its key signed → the connecting peer gets no default-role grants; controls: each cert signed → it does")
	r.Run(rowRoleRecognitionSigned, func() CheckOutcome { return roleRecognitionSigned(ctx, a, "validate/rrsig/"+suffix) })
}

func roleRecognitionSigned(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	ks, err := q.keys(3)
	if err != nil {
		return fixtureFail(err)
	}
	m, c, x := ks[0], ks[1], ks[2]
	idClient := identitysdk.NewClient(a)
	st, qRes, err := idClient.CreateQuorum(ctx, ids(m), 1, "rrsig-"+base)
	if err != nil || st != 200 {
		return fixtureFail(fmt.Errorf("create_quorum: status=%d err=%v", st, err))
	}
	if _, err := mintAndSignControllerCert(ctx, a, idClient, qRes.QuorumID, c.identity.ContentHash, one(m)); err != nil {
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
	// agent stages a fresh agent keypair and an unsigned agent cert from
	// `from`, and returns the keypair and the cert.
	agent := func(from hash.Hash) (crypto.Keypair, hash.Hash, error) {
		kp, err := crypto.Generate()
		if err != nil {
			return crypto.Keypair{}, hash.Hash{}, err
		}
		id, err := kp.IdentityEntity()
		if err != nil {
			return crypto.Keypair{}, hash.Hash{}, err
		}
		if _, err := a.TreePut(ctx, base+"/"+q.tag("agent"), id); err != nil {
			return crypto.Keypair{}, hash.Hash{}, err
		}
		// Unsigned on purpose: a seat that runs §6.3 phase 1 on a local
		// create answers 400 attestation_not_verified and keeps the binding.
		st, res, err := idClient.CreateAttestation(ctx, types.AttestationData{Attesting: from, Attested: id.ContentHash, Properties: agentProps})
		if err != nil || !fixtureCreated(st, res.AttestationHash) {
			return crypto.Keypair{}, hash.Hash{}, fmt.Errorf("create agent cert: status=%d err=%v", st, err)
		}
		return kp, res.AttestationHash, nil
	}
	recognized := func(kp crypto.Keypair) (string, bool, error) {
		skip, msg, isGuest, _ := qrevRecognition(ctx, a, kp, guest)
		if msg != "" {
			return "", false, fmt.Errorf("%s", msg)
		}
		return skip, isGuest, nil
	}

	// Half 1: an unsigned agent cert under the genuine controller C.
	a1, cert1, err := agent(c.identity.ContentHash)
	if err != nil {
		return fixtureFail(err)
	}
	skip, got, err := recognized(a1)
	if err != nil {
		return fixtureFail(err)
	}
	if skip != "" {
		return SkipCheck(skip)
	}
	if got {
		return FailCheck("an UNSIGNED agent cert under a genuine controller recognized the connecting peer (default-role grants issued with identity_required): recognition counted a cert nobody signed")
	}
	if err := q.sign(cert1, c); err != nil {
		return fixtureFail(err)
	}
	if _, got, err = recognized(a1); err != nil {
		return fixtureFail(err)
	} else if !got {
		return FailCheck("control: the agent cert signed by its controller did not recognize the peer, so the refusal above proves nothing")
	}

	// Half 2: an unsigned controller cert from the trusted quorum naming X.
	xCert, err := mintAndSignControllerCert(ctx, a, idClient, qRes.QuorumID, x.identity.ContentHash, nil)
	if err != nil {
		return fixtureFail(err)
	}
	a2, cert2, err := agent(x.identity.ContentHash)
	if err != nil {
		return fixtureFail(err)
	}
	if err := q.sign(cert2, x); err != nil {
		return fixtureFail(err)
	}
	if _, got, err = recognized(a2); err != nil {
		return fixtureFail(err)
	} else if got {
		return FailCheck("an UNSIGNED controller cert from the trusted quorum, under an agent cert its key signed, recognized the connecting peer: any key can make itself a controller of the identity")
	}
	if err := q.sign(xCert, m); err != nil {
		return fixtureFail(err)
	}
	if _, got, err = recognized(a2); err != nil {
		return fixtureFail(err)
	} else if !got {
		return FailCheck("control: the controller cert signed by the quorum did not recognize the peer, so the refusal above proves nothing")
	}
	return PassCheck("recognition counted neither an unsigned agent cert nor an unsigned controller cert; signed, each recognized")
}
