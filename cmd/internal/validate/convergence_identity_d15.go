package validate

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/identity"
	identitysdk "go.entitychurch.org/entity-core-go/ext/identity/sdk"
)

// Companion DRAFT 15's §4 rows that one peer can show over the wire. Items
// 49, 50 and 54 at a contact are in-process at every seat (go:
// ext/identity/companion_d15_test.go); a multi-peer contact row is not
// required for the fold.
const (
	rowID15NotVerified   = "identity_d15_a_statement_that_does_not_verify_is_400"
	rowID15MoveOldPath   = "identity_d15_a_move_checks_the_path_it_leaves"
	rowID15AbsentQuorum  = "identity_d15_configure_naming_an_absent_quorum_is_404"
	rowID15RetirementCap = "identity_d15_a_retirement_by_another_quorum_revokes_no_cap"
)

func addIdentityD15Rows(r *CheckRunner, ctx context.Context, a *PeerClient, suffix string) {
	r.Declare(rowID15NotVerified, "EXTENSION-IDENTITY §6.3 phase 1 (local create), with the post-0.8.3.30 C extension companion DRAFT 15 item 52 — create_attestation of an agent cert, under a controller that chains to a quorum, whose signature is not carried and not held → 400 attestation_not_verified. Control: the same shape with the controller's signature carried in envelope.included → 200")
	r.Declare(rowID15MoveOldPath, "EXTENSION-IDENTITY §6.0d, ENTITY-CORE-PROTOCOL §6.8 row 1, with companion DRAFT 15 item 51 — publish_attestation (internal → public) by a caller whose capability grants publish_attestation over the public tier and not the internal one → 403 capability_denied, and the cert is bound at its old path only. Control: a grant over both tiers → 200, bound at the new path only. A move to the current mode → 200, and the cert is still bound")
	r.Declare(rowID15AbsentQuorum, "EXTENSION-IDENTITY §6.0a, with companion DRAFT 15 item 53 (IDENTITY's table) — configure whose trusts_quorum resolves to no system/quorum entity → 404 quorum_not_found")
	r.Declare(rowID15RetirementCap, "EXTENSION-IDENTITY §3.6, §6.3, with companion DRAFT 15 item 55 — at a peer configured to trust Q, an identity-retirement by another quorum Q′, K-of-N over Q′'s own set, of the controller cert Q issued → process_attestation answers 400 attestation_not_verified and the peer's local peer→controller cap stays bound. Control: Q's own retirement of the same cert → 200, and the cap is revoked. Before item 55 the retirement verified over its own quorum and nothing tied its target to it")

	base := "validate/id15/" + suffix
	r.Run(rowID15NotVerified, func() CheckOutcome { return id15NotVerified(ctx, a, base+"/verify") })
	r.Run(rowID15MoveOldPath, func() CheckOutcome { return id15MoveOldPath(ctx, a, base+"/move") })
	r.Run(rowID15AbsentQuorum, func() CheckOutcome { return id15AbsentQuorum(ctx, a) })
	r.Run(rowID15RetirementCap, func() CheckOutcome { return id15RetirementCap(ctx, a, base+"/retire") })
}

// id15Identity is a quorum over m and its controller cert for c, signed by m.
type id15Identity struct {
	q    hash.Hash
	m, c multiSigSigner
	cert hash.Hash
}

func id15NewIdentity(ctx context.Context, a *PeerClient, q *qd11, name string) (id15Identity, error) {
	ks, err := q.keys(2)
	if err != nil {
		return id15Identity{}, err
	}
	idc := identitysdk.NewClient(a)
	st, qr, err := idc.CreateQuorum(ctx, ids(ks[0]), 1, q.base+"/"+q.tag(name))
	if err != nil || st != 200 {
		return id15Identity{}, fmt.Errorf("create_quorum: status=%d err=%v", st, err)
	}
	cert, err := mintAndSignControllerCert(ctx, a, idc, qr.QuorumID, ks[1].identity.ContentHash, ks[:1])
	if err != nil {
		return id15Identity{}, err
	}
	return id15Identity{q: qr.QuorumID, m: ks[0], c: ks[1], cert: cert}, nil
}

func agentCertUnder(controller hash.Hash, subject hash.Hash) (types.AttestationData, error) {
	props, err := types.EncodeProperties(types.IdentityCertProperties{
		Kind: types.KindIdentityCert, Function: types.FunctionAgent, Mode: types.ModeInternal})
	if err != nil {
		return types.AttestationData{}, err
	}
	return types.AttestationData{Attesting: controller, Attested: subject, Properties: props}, nil
}

func id15NotVerified(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	id, err := id15NewIdentity(ctx, a, q, "q")
	if err != nil {
		return fixtureFail(err)
	}
	subjects, err := q.keys(2)
	if err != nil {
		return fixtureFail(err)
	}
	idc := identitysdk.NewClient(a)
	signed, err := agentCertUnder(id.c.identity.ContentHash, subjects[0].identity.ContentHash)
	if err != nil {
		return fixtureFail(err)
	}
	// The control first: a 400 below means nothing if a signed create is
	// refused too.
	if st, _, err := idc.CreateAttestation(ctx, signed, carry(id.c)...); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("control: create_attestation of an agent cert with its controller's signature carried answered %d (%v); want 200, so the row cannot discriminate", st, err))
	}
	unsigned, err := agentCertUnder(id.c.identity.ContentHash, subjects[1].identity.ContentHash)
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
		return FailCheck(fmt.Sprintf("create_attestation of an agent cert nobody signed answered %d %q; want 400 attestation_not_verified — a local create runs §6.3 phase 1, and a statement whose own signatures fail is the request's fault (item 52)", st, code))
	}
	return PassCheck("an unsigned agent cert → 400 attestation_not_verified; with its controller's signature carried → 200")
}

func id15MoveOldPath(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	id, err := id15NewIdentity(ctx, a, q, "q")
	if err != nil {
		return fixtureFail(err)
	}
	subjects, err := q.keys(1)
	if err != nil {
		return fixtureFail(err)
	}
	idc := identitysdk.NewClient(a)
	cert, err := agentCertUnder(id.c.identity.ContentHash, subjects[0].identity.ContentHash)
	if err != nil {
		return fixtureFail(err)
	}
	st, res, err := idc.CreateAttestation(ctx, cert, carry(id.c)...)
	if err != nil || st != 200 {
		return fixtureFail(fmt.Errorf("create_attestation: status=%d err=%v", st, err))
	}
	h := res.AttestationHash
	internal := identity.InternalCertPath(h)
	public := identity.PublicCertPath(h)
	tier := func(t string) types.GrantEntry {
		return types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"system/identity"}},
			Operations: types.CapabilityScope{Include: []string{"publish_attestation"}},
			Resources:  types.CapabilityScope{Include: []string{"/" + a.RemotePeerID().String() + "/system/identity/" + t + "/cert/*"}},
		}
	}
	move := func(mode string, grants ...types.GrantEntry) (uint, string, error) {
		params, err := types.IdentityPublishAttestationRequestData{AttestationHash: h, NewMode: mode}.ToEntity()
		if err != nil {
			return 0, "", err
		}
		capEnt, capSig, err := a.CreateDispatchCapabilityWithGrants(grants)
		if err != nil {
			return 0, "", fmt.Errorf("mint a capability: %w", err)
		}
		target := public
		if mode == types.ModeInternal {
			target = internal
		}
		env, _, err := a.SendExecuteWithCap(ctx, fmt.Sprintf("entity://%s/system/identity", a.RemotePeerID()), "publish_attestation", params,
			&types.ResourceTarget{Targets: []string{target}}, capEnt, capSig, nil)
		if err != nil {
			return 0, "", fmt.Errorf("publish_attestation: %w", err)
		}
		st, code, _, _ := extractStatusAndCode(env)
		return st, code, nil
	}
	// bound reads a tier path: true at 200 with this cert, false at 404 only.
	bound := func(p string) (bool, error) {
		ent, _, err := a.TreeGet(ctx, p)
		switch {
		case err == nil && ent.ContentHash == h:
			return true, nil
		case err == nil:
			return false, fmt.Errorf("tree:get %s answered 200 with %s", p, ent.ContentHash)
		case strings.Contains(err.Error(), "status 404"):
			return false, nil
		}
		return false, fmt.Errorf("tree:get %s: %w", p, err)
	}
	st, code, err := move(types.ModePublic, tier("public"))
	if err != nil {
		return fixtureFail(err)
	}
	if st != 403 || code != "capability_denied" {
		return FailCheck(fmt.Sprintf("publish_attestation internal → public, granted over the public tier only, answered %d %q; want 403 capability_denied — unbind(old_path) is a write the caller's request decides (item 51)", st, code))
	}
	if in, err := bound(internal); err != nil {
		return fixtureFail(err)
	} else if !in {
		return FailCheck("a refused move removed the cert from its old path")
	}
	if pub, err := bound(public); err != nil {
		return fixtureFail(err)
	} else if pub {
		return FailCheck("a refused move bound the cert at its new path")
	}
	if st, code, err = move(types.ModePublic, tier("public"), tier("internal")); err != nil {
		return fixtureFail(err)
	} else if st != 200 {
		return FailCheck(fmt.Sprintf("control: publish_attestation granted over both tiers answered %d %q; want 200", st, code))
	}
	if in, err := bound(internal); err != nil {
		return fixtureFail(err)
	} else if in {
		return FailCheck("control: after the move the cert is still at its old path")
	}
	if pub, err := bound(public); err != nil {
		return fixtureFail(err)
	} else if !pub {
		return FailCheck("control: after the move the cert is not at its new path")
	}
	if st, code, err = move(types.ModePublic, tier("public"), tier("internal")); err != nil {
		return fixtureFail(err)
	} else if st != 200 {
		return FailCheck(fmt.Sprintf("a move to the current mode answered %d %q; want 200, a no-op", st, code))
	}
	if pub, err := bound(public); err != nil {
		return fixtureFail(err)
	} else if !pub {
		return FailCheck("a move to the current mode removed the attestation — phase 3 bound the path and then unbound it (item 51's same-mode rule)")
	}
	return PassCheck("a move granted over the target tier only → 403 and nothing moved; over both → 200 and moved; to the current mode → 200 and still bound")
}

func id15AbsentQuorum(ctx context.Context, a *PeerClient) CheckOutcome {
	var raw [33]byte
	raw[0], raw[1] = 0x00, 0xd1
	absent, err := hash.FromBytes(raw[:])
	if err != nil {
		return fixtureFail(err)
	}
	params, err := types.IdentityConfigureRequestData{TrustsQuorum: absent}.ToEntity()
	if err != nil {
		return fixtureFail(err)
	}
	env, _, err := a.SendExecute(ctx, fmt.Sprintf("entity://%s/system/identity", a.RemotePeerID()), "configure", params,
		&types.ResourceTarget{Targets: []string{identity.PeerConfigPath}})
	if err != nil {
		return fixtureFail(fmt.Errorf("configure: %w", err))
	}
	if st, code, _, _ := extractStatusAndCode(env); st != 404 || code != "quorum_not_found" {
		return FailCheck(fmt.Sprintf("configure naming an absent quorum answered %d %q; want 404 quorum_not_found (IDENTITY's table, item 53)", st, code))
	}
	return PassCheck("configure naming an absent quorum → 404 quorum_not_found")
}

func id15RetirementCap(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	victim, err := id15NewIdentity(ctx, a, q, "q")
	if err != nil {
		return fixtureFail(err)
	}
	hostile, err := id15NewIdentity(ctx, a, q, "q-prime")
	if err != nil {
		return fixtureFail(err)
	}
	idc := identitysdk.NewClient(a)
	st, cfg, err := idc.Configure(ctx, types.IdentityConfigureRequestData{
		TrustsQuorum: victim.q,
		ControllerGrants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{base + "/*"}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
		}},
	})
	if err != nil || st != 200 || len(cfg.LocalPeerToControllerCaps) != 1 {
		return fixtureFail(fmt.Errorf("configure trusting Q: status=%d caps=%d err=%v (want 200, 1)", st, len(cfg.LocalPeerToControllerCaps), err))
	}
	capPath := "system/capability/grants/identity/peer-to-controller/" + hex.EncodeToString(victim.c.identity.ContentHash.Bytes())
	capBound := func() (bool, error) {
		_, _, err := a.TreeGet(ctx, capPath)
		switch {
		case err == nil:
			return true, nil
		case strings.Contains(err.Error(), "status 404"):
			return false, nil
		}
		return false, fmt.Errorf("tree:get %s: %w", capPath, err)
	}
	if ok, err := capBound(); err != nil || !ok {
		return fixtureFail(fmt.Errorf("the local peer→controller cap is not at %s after configure (%v)", capPath, err))
	}
	retire := func(by id15Identity) (uint, string, error) {
		props, err := types.EncodeProperties(types.IdentityRetirementProperties{Kind: types.KindIdentityRetirement, TargetCert: victim.cert})
		if err != nil {
			return 0, "", err
		}
		ret := types.AttestationData{Attesting: by.q, Attested: victim.c.identity.ContentHash, Properties: props}
		// The create binds the retirement; at a seat that runs §6.3 phase 1
		// on a local create it answers 400 for Q′'s and keeps the binding.
		cst, res, err := idc.CreateAttestation(ctx, ret, carry(by.m)...)
		if err != nil || !fixtureCreated(cst, res.AttestationHash) {
			return 0, "", fmt.Errorf("create_attestation of the retirement: status=%d err=%v", cst, err)
		}
		path := identity.InternalCertPath(res.AttestationHash)
		if err := signAttestationKofN(ctx, a, res.AttestationHash, []multiSigSigner{by.m}); err != nil {
			return 0, "", err
		}
		// The request is the stored path, and params carry nothing
		// (companion DRAFT 16 item 59, ruling go's A-G-04d-4).
		return processAttestation(ctx, a, path, nil)
	}
	st, code, err := retire(hostile)
	if err != nil {
		return fixtureFail(err)
	}
	ok, err := capBound()
	if err != nil {
		return fixtureFail(err)
	}
	if !ok {
		return FailCheck(fmt.Sprintf("Q′'s retirement of the controller cert Q issued revoked this peer's local peer→controller cap (process_attestation answered %d %q): a lifecycle event answers to the reader's own anchor, trusts_quorum = Q (item 55)", st, code))
	}
	if st != 400 || code != "attestation_not_verified" {
		return FailCheck(fmt.Sprintf("process_attestation of Q′'s retirement answered %d %q; want 400 attestation_not_verified (items 52, 55)", st, code))
	}
	if st, code, err = retire(victim); err != nil {
		return fixtureFail(err)
	} else if st != 200 {
		return FailCheck(fmt.Sprintf("control: process_attestation of Q's own retirement answered %d %q; want 200, so the refusal above cannot be told from a peer that applies no retirement", st, code))
	}
	if ok, err := capBound(); err != nil {
		return fixtureFail(err)
	} else if ok {
		return FailCheck("control: Q's own retirement of its controller cert left the local peer→controller cap bound, so the row cannot discriminate")
	}
	return PassCheck("Q′'s retirement of Q's controller cert → 400 attestation_not_verified and the cap stays; Q's own → 200 and the cap is revoked")
}
