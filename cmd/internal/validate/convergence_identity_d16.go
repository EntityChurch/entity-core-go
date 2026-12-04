package validate

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/identity"
	identitysdk "go.entitychurch.org/entity-core-go/ext/identity/sdk"
)

// Companion DRAFT 16's §4 rows that one peer can show over the wire. Items
// 56, 58 and 60, and item 59's dead entry, need a contacts entry seeded from
// another identity's publish; they are in-process at every seat (go:
// ext/identity/companion_d16_test.go), as DRAFT 15's contact rows are.
const (
	rowID16RecoveredTarget = "identity_d16_a_recovered_target_holds_nothing"
	rowID16ProcessRequest  = "identity_d16_process_attestation_reads_its_path"
	rowID16InvokedNoUnbind = "identity_d16_an_invoked_process_attestation_unbinds_nothing"
)

func addIdentityD16Rows(r *CheckRunner, ctx context.Context, a *PeerClient, suffix string) {
	r.Declare(rowID16RecoveredTarget, "EXTENSION-IDENTITY §3.6, §9.6, with the post-0.8.3.30 C extension companion DRAFT 16 item 57 — at a peer configured to trust Q, after Q's identity-rotation-recovery of controller C onto C′ is processed, configure mints one local peer→controller cap, to C′, and none to C. Control: before the recovery, configure mints one, to C. Before item 57 a recovery carried target_cert and not supersedes, so the recovered cert stayed live and the compromised key kept its cap")
	r.Declare(rowID16ProcessRequest, "EXTENSION-IDENTITY §6, with companion DRAFT 16 item 59 — process_attestation's request is the attestation's stored path and its params carry nothing: a retirement by Q, processed with the path alone, is applied (200). process_attestation naming an unbound path → 404 attestation_not_found, with the attestation's hash in params, which is not part of the request")

	r.Declare(rowID16InvokedNoUnbind, "EXTENSION-IDENTITY §6.3 phase 2a, with companion DRAFT 15 item 52 and DRAFT 16 item 59 — create_attestation of an agent cert nobody signed → 400 attestation_not_verified and the cert stays bound (item 52); process_attestation invoked over that path → 400 attestation_not_verified, and the cert is STILL bound. Phase 2a's fail-closed unbind is for a binding that arrived; an invoked operation produces none, and unbinding on its failure lets any caller granted process_attestation delete an attestation kept bound for its signatures")

	base := "validate/id16/" + suffix
	r.Run(rowID16RecoveredTarget, func() CheckOutcome { return id16RecoveredTarget(ctx, a, base+"/recover") })
	r.Run(rowID16ProcessRequest, func() CheckOutcome { return id16ProcessRequest(ctx, a, base+"/process") })
	r.Run(rowID16InvokedNoUnbind, func() CheckOutcome { return id16InvokedNoUnbind(ctx, a, base+"/invoked") })
}

// processAttestation sends process_attestation as item 59 rules it: the
// stored path is the resource and params carry nothing. extra, when set, is
// sent as params to show that a seat ignores it.
func processAttestation(ctx context.Context, a *PeerClient, path string, extra *entity.Entity) (uint, string, error) {
	params := entity.Entity{}
	if extra != nil {
		params = *extra
	} else {
		raw, err := ecf.Encode(struct{}{})
		if err != nil {
			return 0, "", err
		}
		if params, err = entity.NewEntity("primitive/any", raw); err != nil {
			return 0, "", err
		}
	}
	env, _, err := a.SendExecute(ctx, fmt.Sprintf("entity://%s/system/identity", a.RemotePeerID()), "process_attestation", params,
		&types.ResourceTarget{Targets: []string{path}})
	if err != nil {
		return 0, "", fmt.Errorf("process_attestation: %w", err)
	}
	st, code, _, _ := extractStatusAndCode(env)
	return st, code, nil
}

func peerToControllerCapPath(controller hash.Hash) string {
	return "system/capability/grants/identity/peer-to-controller/" + hex.EncodeToString(controller.Bytes())
}

func capBoundAt(ctx context.Context, a *PeerClient, path string) (bool, error) {
	_, _, err := a.TreeGet(ctx, path)
	switch {
	case err == nil:
		return true, nil
	case strings.Contains(err.Error(), "status 404"):
		return false, nil
	}
	return false, fmt.Errorf("tree:get %s: %w", path, err)
}

func id16RecoveredTarget(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	id, err := id15NewIdentity(ctx, a, q, "q")
	if err != nil {
		return fixtureFail(err)
	}
	fresh, err := q.keys(1)
	if err != nil {
		return fixtureFail(err)
	}
	cNew := fresh[0].identity.ContentHash
	idc := identitysdk.NewClient(a)
	configure := func() (types.IdentityConfigureResultData, error) {
		st, cfg, err := idc.Configure(ctx, types.IdentityConfigureRequestData{
			TrustsQuorum: id.q,
			ControllerGrants: []types.GrantEntry{{
				Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
				Resources:  types.CapabilityScope{Include: []string{base + "/*"}},
				Operations: types.CapabilityScope{Include: []string{"get"}},
			}},
		})
		if err != nil || st != 200 {
			return cfg, fmt.Errorf("configure trusting Q: status=%d err=%v", st, err)
		}
		return cfg, nil
	}
	cfg, err := configure()
	if err != nil {
		return fixtureFail(err)
	}
	if len(cfg.LocalPeerToControllerCaps) != 1 {
		return FailCheck(fmt.Sprintf("control: before the recovery configure minted %d caps; want 1, to C, so the row cannot discriminate", len(cfg.LocalPeerToControllerCaps)))
	}
	if ok, err := capBoundAt(ctx, a, peerToControllerCapPath(id.c.identity.ContentHash)); err != nil || !ok {
		return fixtureFail(fmt.Errorf("control: C's local peer→controller cap is not bound after configure (%v)", err))
	}

	old := id.c.identity.ContentHash
	props, err := types.EncodeProperties(types.IdentityRotationRecoveryProperties{
		Kind: types.KindIdentityRotationRecovery, TargetCert: id.cert, OldHandle: &old})
	if err != nil {
		return fixtureFail(err)
	}
	rec := types.AttestationData{Attesting: id.q, Attested: cNew, Properties: props}
	cst, res, err := idc.CreateAttestation(ctx, rec, carry(id.m)...)
	if err != nil || !fixtureCreated(cst, res.AttestationHash) {
		return fixtureFail(fmt.Errorf("create_attestation of Q's recovery: status=%d err=%v", cst, err))
	}
	if err := signAttestationKofN(ctx, a, res.AttestationHash, []multiSigSigner{id.m}); err != nil {
		return fixtureFail(err)
	}
	if st, code, err := processAttestation(ctx, a, identity.InternalCertPath(res.AttestationHash), nil); err != nil {
		return fixtureFail(err)
	} else if st != 200 {
		return FailCheck(fmt.Sprintf("process_attestation of Q's own recovery, at a peer trusting Q, answered %d %q; want 200 (items 55, 58, 59)", st, code))
	}

	cfg, err = configure()
	if err != nil {
		return fixtureFail(err)
	}
	newBound, err := capBoundAt(ctx, a, peerToControllerCapPath(cNew))
	if err != nil {
		return fixtureFail(err)
	}
	if !newBound {
		return FailCheck("after Q's recovery of C onto C′, configure minted no cap to C′: the recovery keeps the function it inherits from its target (item 57)")
	}
	if len(cfg.LocalPeerToControllerCaps) != 1 {
		return FailCheck(fmt.Sprintf("after Q's recovery of C onto C′, configure minted %d caps; want 1, to C′ — an applied recovery's target is treated as a retired cert, and the compromised key holds nothing (item 57)", len(cfg.LocalPeerToControllerCaps)))
	}
	return PassCheck("before the recovery configure mints one cap, to C; after Q's recovery of C onto C′, one, to C′")
}

func id16ProcessRequest(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	id, err := id15NewIdentity(ctx, a, q, "q")
	if err != nil {
		return fixtureFail(err)
	}
	idc := identitysdk.NewClient(a)
	if st, _, err := idc.Configure(ctx, types.IdentityConfigureRequestData{TrustsQuorum: id.q}); err != nil || st != 200 {
		return fixtureFail(fmt.Errorf("configure trusting Q: status=%d err=%v", st, err))
	}
	props, err := types.EncodeProperties(types.IdentityRetirementProperties{Kind: types.KindIdentityRetirement, TargetCert: id.cert})
	if err != nil {
		return fixtureFail(err)
	}
	ret := types.AttestationData{Attesting: id.q, Attested: id.c.identity.ContentHash, Properties: props}
	cst, res, err := idc.CreateAttestation(ctx, ret, carry(id.m)...)
	if err != nil || !fixtureCreated(cst, res.AttestationHash) {
		return fixtureFail(fmt.Errorf("create_attestation of Q's retirement: status=%d err=%v", cst, err))
	}
	if err := signAttestationKofN(ctx, a, res.AttestationHash, []multiSigSigner{id.m}); err != nil {
		return fixtureFail(err)
	}
	if st, code, err := processAttestation(ctx, a, identity.InternalCertPath(res.AttestationHash), nil); err != nil {
		return fixtureFail(err)
	} else if st != 200 {
		return FailCheck(fmt.Sprintf("process_attestation of Q's retirement, sent as its stored path with nothing in params, answered %d %q; want 200 — the request is the path (item 59)", st, code))
	}

	raw, err := ecf.Encode(struct {
		AttestationHash hash.Hash `cbor:"attestation_hash"`
	}{res.AttestationHash})
	if err != nil {
		return fixtureFail(err)
	}
	extra, err := entity.NewEntity("primitive/any", raw)
	if err != nil {
		return fixtureFail(err)
	}
	var unbound [33]byte
	unbound[1] = 0xd6
	unboundHash, _ := hash.FromBytes(unbound[:])
	if st, code, err := processAttestation(ctx, a, identity.InternalCertPath(unboundHash), &extra); err != nil {
		return fixtureFail(err)
	} else if st != 404 || code != "attestation_not_found" {
		return FailCheck(fmt.Sprintf("process_attestation naming an unbound path, with a bound attestation's hash in params, answered %d %q; want 404 attestation_not_found — params are not the request (item 59)", st, code))
	}
	return PassCheck("a retirement processed by its path alone → 200; an unbound path, whatever params carry → 404 attestation_not_found")
}

func id16InvokedNoUnbind(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	id, err := id15NewIdentity(ctx, a, q, "q")
	if err != nil {
		return fixtureFail(err)
	}
	subjects, err := q.keys(1)
	if err != nil {
		return fixtureFail(err)
	}
	unsigned, err := agentCertUnder(id.c.identity.ContentHash, subjects[0].identity.ContentHash)
	if err != nil {
		return fixtureFail(err)
	}
	ent, err := unsigned.ToEntity()
	if err != nil {
		return fixtureFail(err)
	}
	params, err := types.IdentityCreateAttestationRequestData{AttestationData: unsigned}.ToEntity()
	if err != nil {
		return fixtureFail(err)
	}
	path, err := identity.CanonicalCertPath(unsigned)
	if err != nil {
		return fixtureFail(err)
	}
	env, _, err := a.SendExecute(ctx, fmt.Sprintf("entity://%s/system/identity", a.RemotePeerID()), "create_attestation", params,
		&types.ResourceTarget{Targets: []string{path}})
	if err != nil {
		return fixtureFail(fmt.Errorf("create_attestation: %w", err))
	}
	if st, code, _, _ := extractStatusAndCode(env); st != 400 || code != "attestation_not_verified" {
		return FailCheck(fmt.Sprintf("create_attestation of an agent cert nobody signed answered %d %q; want 400 attestation_not_verified (item 52), so the row cannot reach its subject", st, code))
	}
	bound := func() (bool, error) {
		got, _, err := a.TreeGet(ctx, path)
		switch {
		case err == nil && got.ContentHash == ent.ContentHash:
			return true, nil
		case err == nil:
			return false, fmt.Errorf("tree:get %s answered 200 with %s", path, got.ContentHash)
		case strings.Contains(err.Error(), "status 404"):
			return false, nil
		}
		return false, fmt.Errorf("tree:get %s: %w", path, err)
	}
	if ok, err := bound(); err != nil {
		return fixtureFail(err)
	} else if !ok {
		return FailCheck("control: a local create that answered 400 did not keep its binding — item 52 keeps it for the caller to re-submit with signatures, so the row cannot discriminate")
	}
	st, code, err := processAttestation(ctx, a, path, nil)
	if err != nil {
		return fixtureFail(err)
	}
	if st != 400 || code != "attestation_not_verified" {
		return FailCheck(fmt.Sprintf("process_attestation of a cert nobody signed answered %d %q; want 400 attestation_not_verified (item 52)", st, code))
	}
	if ok, err := bound(); err != nil {
		return fixtureFail(err)
	} else if !ok {
		return FailCheck("an invoked process_attestation unbound the cert it refused: phase 2a's fail-closed unbind is for a binding that arrived (§6.3), and an invoked operation produces none — any caller granted process_attestation could delete an attestation kept bound for its signatures (items 52, 59)")
	}
	return PassCheck("a local create nobody signed → 400 and kept bound; process_attestation over it → 400 and still bound")
}
