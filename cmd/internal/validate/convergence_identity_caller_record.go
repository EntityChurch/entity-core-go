package validate

import (
	"context"
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/identity"
	identitysdk "go.entitychurch.org/entity-core-go/ext/identity/sdk"
)

// The identity repair set §7.6 rows: a configure at a caller's request is a
// stored record, and the controller cap is minted from it. §7.6 names what a
// check set must drive — a caller-requested configure, then the caller's
// token revoked, then an arriving controller cert: no cap; a controller cap
// carries no parent and no minted_under; its expires_at is never later than
// the caller's — and arch's order row: the bound is phase 3's, so a
// beyond-authority configure naming a missing quorum is 404 quorum_not_found.
//
// The caller is the harness presenting P, a self-delegated link narrowed to
// configure over peer-config and tree:get over the row's own subtree: under
// open access the handshake token covers everything, so "beyond" exists only
// under a narrowed P, and P is the token the row revokes. Its patterns are
// absolute (a link's relative pattern reads in its granter's namespace).
//
// State: every configure here rewrites system/identity/peer-config. Each row
// builds its own quorum and keys, and each ends on an arm whose record is
// live (the controls run last), so the peer is left trusting a quorum under
// an unrevoked caller. Every later row in the category configures before it
// reads peer-config.

const (
	rowCR76RevokedArrival = "identity_r76_a_revoked_callers_record_mints_nothing_on_arrival"
	rowCR76NoLink         = "identity_r76_the_controller_cap_carries_no_parent_and_no_minted_under"
	rowCR76Expiry         = "identity_r76_the_controller_cap_expires_no_later_than_the_caller"
	rowCR76BoundOrder     = "identity_r76_beyond_authority_naming_a_missing_quorum_is_404"
	rowCR76Cascade        = "identity_r76_revoking_the_callers_token_revokes_the_controller_caps_minted_from_its_record"
	rowCR78NoSeed         = "identity_r78_create_quorum_writes_no_peer_config"
)

func addIdentityCallerRecordRows(r *CheckRunner, ctx context.Context, a *PeerClient, suffix string) {
	r.Declare(rowCR76BoundOrder, "EXTENSION-IDENTITY §6.0a with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.6 and ENTITY-CORE-PROTOCOL §6.2 (Mints at a caller's request) — the bound is phase 3's: a configure presented under a narrowed capability P, whose controller_grants exceed P and whose trusts_quorum resolves to no system/quorum entity → 404 quorum_not_found (phase 1). Controls: the same beyond-authority grants naming a quorum that exists → 403 scope_exceeds_authority; within P → 200")
	r.Declare(rowCR76NoLink, "EXTENSION-IDENTITY §6.0a with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.6 rule 2 and ENTITY-CORE-PROTOCOL §5.2, §5.5 — the local peer→controller cap minted by a configure at a caller's request is this peer's grant: granter = the local peer, no parent and no minted_under; presented by its controller it is admitted (a cap carrying parent fails §5.5 linkage, one carrying minted_under is refused at presentation)")
	r.Declare(rowCR76Expiry, "EXTENSION-IDENTITY §6.0a with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.6 rules 1 and 2 and ENTITY-CORE-PROTOCOL §6.2 (Mints at a caller's request) — a configure presented under P whose expires_at is earlier than the handshake token's mints a controller cap whose expires_at is set and no later than P's")
	r.Declare(rowCR76RevokedArrival, "EXTENSION-IDENTITY §6.3 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.6 rule 3 and ENTITY-CORE-PROTOCOL §5.1 — a configure at a caller's request under P, then P revoked (system/capability:revoke), then a controller cert from the trusted quorum, signed, arriving by system/tree:merge: the cert is accepted and no local peer→controller cap is minted for it. Control: the same flow on a fresh quorum with P′ not revoked → the cap is minted, with no parent, no minted_under and expires_at no later than P′'s")

	r.Declare(rowCR76Cascade, "EXTENSION-IDENTITY §6.4 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.6 item 4 (ruled 2026-11-09) — a configure at a caller's request under P mints C's controller cap, and C's presentation is admitted; P is then revoked (system/capability:revoke), and C presenting the same cap is refused 403: revoking peer_config's minted_under revokes the caps minted from it. P carries no expires_at where the handshake token has none, which is the case time cannot bound. Ends on a live configure under a fresh P′")
	r.Declare(rowCR78NoSeed, "EXTENSION-IDENTITY §6 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.8 (ruled 2026-11-09) — create_quorum writes no peer_config: on a peer with a record it is unchanged, and with the record removed create_quorum binds the quorum and leaves system/identity/peer-config unbound. The record is put back as it was")

	base := "validate/r76/" + suffix
	r.Run(rowCR76BoundOrder, func() CheckOutcome { return cr76BoundOrder(ctx, a, base+"/order") })
	r.Run(rowCR76NoLink, func() CheckOutcome { return cr76NoLink(ctx, a, base+"/nolink") })
	r.Run(rowCR76Expiry, func() CheckOutcome { return cr76Expiry(ctx, a, base+"/expiry") })
	r.Run(rowCR76RevokedArrival, func() CheckOutcome { return cr76RevokedArrival(ctx, a, base+"/revoked") })
	r.Run(rowCR76Cascade, func() CheckOutcome { return cr76Cascade(ctx, a, base+"/cascade") })
	r.Run(rowCR78NoSeed, func() CheckOutcome { return cr78NoSeed(ctx, a, base+"/noseed") })
}

// cr76Caller is P: the presented link and the expiry it carries.
type cr76Caller struct {
	chain selfChain
	leaf  hash.Hash
	exp   uint64
}

// cr76MintCaller mints P over configure of peer-config and tree:get under
// base, expiring before the handshake token so a peer that stamps the wrong
// token's expiry is told apart.
func cr76MintCaller(a *PeerClient, base string) (cr76Caller, error) {
	exp := uint64(time.Now().UnixMilli()) + 4*60*1000
	if conn, err := a.ConnectionCapExpiresAt(); err != nil {
		return cr76Caller{}, err
	} else if conn != nil {
		if *conn <= uint64(time.Now().UnixMilli())+60*1000 {
			return cr76Caller{}, fmt.Errorf("the handshake token expires at %d, too soon to mint a link under it", *conn)
		}
		if *conn-30*1000 < exp {
			exp = *conn - 30*1000
		}
	}
	return cr76MintCallerAt(a, base, &exp)
}

// cr76MintCallerAt mints P over configure of peer-config and tree:get under
// base, expiring at exp (nil: no expires_at; exp in the result is then 0).
// nil sets noExpiry: mintSelfChain otherwise stamps now+5 min on a link
// passed none, and until cut E it did here, so the cascade row that names
// "P carries no expires_at" drove a five-minute P on a handshake token with
// no expiry, and time — not the cascade — could have bounded the cap.
func cr76MintCallerAt(a *PeerClient, base string, exp *uint64) (cr76Caller, error) {
	chain, err := mintSelfChain(a, []chainCap{{
		grant: types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"system/identity"}},
			Resources:  types.CapabilityScope{Include: []string{"/*/" + identity.PeerConfigPath}},
			Operations: types.CapabilityScope{Include: []string{"configure"}},
		},
		extra:     []types.GrantEntry{treeGetGrant("/*/" + base + "/*")},
		expiresAt: exp,
		noExpiry:  exp == nil,
	}})
	if err != nil {
		return cr76Caller{}, fmt.Errorf("mint the caller's link P: %w", err)
	}
	c := cr76Caller{chain: chain, leaf: chain.links[len(chain.links)-1]}
	if exp != nil {
		c.exp = *exp
	}
	return c, nil
}

// cr76ControllerGrants are within P: tree:get under base, in the local frame.
func cr76ControllerGrants(base string) []types.GrantEntry {
	return []types.GrantEntry{treeGetGrant(base + "/*")}
}

// cr76Configure sends configure presenting P.
func cr76Configure(a *PeerClient, p cr76Caller, req types.IdentityConfigureRequestData) (uint, string, types.IdentityConfigureResultData, error) {
	params, err := req.ToEntity()
	if err != nil {
		return 0, "", types.IdentityConfigureResultData{}, err
	}
	st, code, rd, err := s15Send(a, p.chain, "system/identity", "configure", params, identity.PeerConfigPath)
	if err != nil {
		return st, code, types.IdentityConfigureResultData{}, fmt.Errorf("configure under P: %w", err)
	}
	if st != 200 || rd == nil {
		return st, code, types.IdentityConfigureResultData{}, nil
	}
	var res entity.Entity
	if err := ecf.Decode(rd.Result, &res); err != nil {
		return st, code, types.IdentityConfigureResultData{}, fmt.Errorf("decode configure result: %w", err)
	}
	out, err := types.IdentityConfigureResultDataFromEntity(res)
	if err != nil {
		return st, code, out, fmt.Errorf("decode configure result: %w", err)
	}
	return st, code, out, nil
}

// cr76Quorum is a fresh 1-of-1 quorum Q over m, and a fresh controller key c.
type cr76Quorum struct {
	q    hash.Hash
	m, c multiSigSigner
}

func cr76NewQuorum(ctx context.Context, a *PeerClient, qd *qd11, name string) (cr76Quorum, error) {
	ks, err := qd.keys(2)
	if err != nil {
		return cr76Quorum{}, err
	}
	st, qr, err := identitysdk.NewClient(a).CreateQuorum(ctx, ids(ks[0]), 1, qd.base+"/"+qd.tag(name))
	if err != nil || st != 200 {
		return cr76Quorum{}, fmt.Errorf("create_quorum: status=%d err=%v", st, err)
	}
	return cr76Quorum{q: qr.QuorumID, m: ks[0], c: ks[1]}, nil
}

// cr76ArriveCert sends Q's controller cert for c, signed by m, to the peer by
// system/tree:merge — an arrival, which runs §6.3's phase-2 cap effects — and
// requires that the cert is still bound afterwards: a deny arm whose cert was
// refused would show no cap for a reason that is not §7.6's.
func cr76ArriveCert(ctx context.Context, a *PeerClient, id cr76Quorum) (hash.Hash, error) {
	props, err := types.EncodeProperties(types.IdentityCertProperties{
		Kind: types.KindIdentityCert, Function: types.FunctionController, Mode: types.ModeInternal})
	if err != nil {
		return hash.Hash{}, err
	}
	cert, err := types.AttestationData{Attesting: id.q, Attested: id.c.identity.ContentHash, Properties: props}.ToEntity()
	if err != nil {
		return hash.Hash{}, err
	}
	sig, err := signatureBy(id.m, cert.ContentHash)
	if err != nil {
		return hash.Hash{}, err
	}
	bare := identity.InternalCertPath(cert.ContentHash)
	st, code, err := mergeAt(ctx, a, []mergeBinding{{peerPath(a, bare), cert}}, []entity.Entity{sig, id.m.identity})
	if err != nil {
		return hash.Hash{}, err
	}
	if st != 200 {
		return hash.Hash{}, fmt.Errorf("the controller cert arriving by tree:merge answered %d %q; want 200", st, code)
	}
	if ok, err := capBoundAt(ctx, a, bare); err != nil {
		return hash.Hash{}, err
	} else if !ok {
		return hash.Hash{}, fmt.Errorf("the arriving controller cert, signed by Q's member, was unbound at %s: it did not verify, so no cap could be minted for it whatever the record says", bare)
	}
	return cert.ContentHash, nil
}

// cr76WaitCap polls for c's local peer→controller cap for up to d: a seat
// may run its arrival effects after the merge answers.
func cr76WaitCap(ctx context.Context, a *PeerClient, controller hash.Hash, d time.Duration) (bool, error) {
	deadline := time.Now().Add(d)
	for {
		ok, err := capBoundAt(ctx, a, peerToControllerCapPath(controller))
		if err != nil || ok || time.Now().After(deadline) {
			return ok, err
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// cr76ReadCap reads c's local peer→controller cap and its signature.
func cr76ReadCap(ctx context.Context, a *PeerClient, controller hash.Hash) (entity.Entity, types.CapabilityTokenData, error) {
	path := peerToControllerCapPath(controller)
	ent, _, err := a.TreeGet(ctx, path)
	if err != nil {
		return entity.Entity{}, types.CapabilityTokenData{}, fmt.Errorf("tree:get %s: %w", path, err)
	}
	cd, err := types.CapabilityTokenDataFromEntity(ent)
	if err != nil {
		return entity.Entity{}, types.CapabilityTokenData{}, fmt.Errorf("%s does not hold a capability: %w", path, err)
	}
	return ent, cd, nil
}

// cr76LinkFault is rule 2's shape on a controller cap: the peer's grant to
// controller, no parent, no minted_under. "" when it holds.
func cr76LinkFault(a *PeerClient, cd types.CapabilityTokenData, controller hash.Hash) string {
	if g, ok := cd.Granter.SingleHash(); !ok || g != a.RemotePeerIdentityHash() {
		return "its granter is not the local peer"
	}
	if cd.Grantee != controller {
		return fmt.Sprintf("its grantee is %s, not the controller %s", cd.Grantee, controller)
	}
	if cd.Parent != nil {
		return fmt.Sprintf("it carries parent %s: written as parent the caller's token fails §5.5 linkage (the cap's granter is this peer, the parent's grantee the caller)", *cd.Parent)
	}
	if cd.MintedUnder != nil {
		return fmt.Sprintf("it carries minted_under %s: minted_under is the peer's stored authority and a bearer credential carrying it is refused at every presentation (§5.2 step 3); it belongs on peer_config", *cd.MintedUnder)
	}
	return ""
}

// cr76ExpiryFault is rule 2's lifetime: set, and no later than the caller's.
func cr76ExpiryFault(cd types.CapabilityTokenData, callerExp uint64) string {
	if cd.ExpiresAt == nil {
		return fmt.Sprintf("it carries no expires_at, under a caller whose token expires at %d", callerExp)
	}
	if *cd.ExpiresAt > callerExp {
		return fmt.Sprintf("its expires_at %d is later than the caller's %d", *cd.ExpiresAt, callerExp)
	}
	return ""
}

func cr76BoundOrder(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	p, err := cr76MintCaller(a, base)
	if err != nil {
		return fixtureFail(err)
	}
	qd := newQD11(ctx, a, base)
	id, err := cr76NewQuorum(ctx, a, qd, "q")
	if err != nil {
		return fixtureFail(err)
	}
	beyond := []types.GrantEntry{treeGetGrant("*")}
	var raw [33]byte
	raw[0], raw[1] = 0x00, 0x76
	absent, err := hash.FromBytes(raw[:])
	if err != nil {
		return fixtureFail(err)
	}

	// Controls first: the bound is live under P, and P admits a configure.
	st, code, _, err := cr76Configure(a, p, types.IdentityConfigureRequestData{TrustsQuorum: id.q, ControllerGrants: beyond})
	if err != nil {
		return fixtureFail(err)
	}
	if st != 403 || code != "scope_exceeds_authority" {
		return FailCheck(fmt.Sprintf("control: a configure under P whose controller_grants exceed P, naming a quorum that exists, answered %d %q; want 403 scope_exceeds_authority — the bound is not measured, so the order arm proves nothing", st, code))
	}
	st, code, _, err = cr76Configure(a, p, types.IdentityConfigureRequestData{TrustsQuorum: id.q, ControllerGrants: cr76ControllerGrants(base)})
	if err != nil {
		return fixtureFail(err)
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("control: a configure under P within P answered %d %q; want 200", st, code))
	}

	// The arm: beyond P and naming no quorum. Phase 1 refuses it first.
	st, code, _, err = cr76Configure(a, p, types.IdentityConfigureRequestData{TrustsQuorum: absent, ControllerGrants: beyond})
	if err != nil {
		return fixtureFail(err)
	}
	if st != 404 || code != "quorum_not_found" {
		return FailCheck(fmt.Sprintf("a configure under P whose controller_grants exceed P and whose trusts_quorum resolves to nothing answered %d %q; want 404 quorum_not_found — §6.0a's bound is phase 3's, after phase 1's quorum check (repair set §7.6)", st, code))
	}
	return PassCheck("beyond P naming a missing quorum → 404 quorum_not_found; controls: beyond P naming Q → 403 scope_exceeds_authority, within P → 200")
}

func cr76NoLink(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	p, err := cr76MintCaller(a, base)
	if err != nil {
		return fixtureFail(err)
	}
	qd := newQD11(ctx, a, base)
	id, err := cr76NewQuorum(ctx, a, qd, "q")
	if err != nil {
		return fixtureFail(err)
	}
	if _, err := mintAndSignControllerCert(ctx, a, identitysdk.NewClient(a), id.q, id.c.identity.ContentHash, one(id.m)); err != nil {
		return fixtureFail(err)
	}
	st, code, cfg, err := cr76Configure(a, p, types.IdentityConfigureRequestData{TrustsQuorum: id.q, ControllerGrants: cr76ControllerGrants(base)})
	if err != nil {
		return fixtureFail(err)
	}
	if st != 200 || len(cfg.LocalPeerToControllerCaps) != 1 {
		return FailCheck(fmt.Sprintf("a configure under P trusting Q, with Q's controller cert for C live, answered %d %q with %d caps; want 200 and one cap, to C", st, code, len(cfg.LocalPeerToControllerCaps)))
	}
	capEnt, cd, err := cr76ReadCap(ctx, a, id.c.identity.ContentHash)
	if err != nil {
		return FailCheck("the configure reported a cap, and none is bound at C's peer→controller path: " + err.Error())
	}
	if f := cr76LinkFault(a, cd, id.c.identity.ContentHash); f != "" {
		return FailCheck("the controller cap minted at a caller's request: " + f + " (repair set §7.6 rule 2)")
	}

	// Presented by its controller, the cap is admitted for what it grants.
	target := base + "/" + qd.tag("target")
	if _, err := a.TreePut(ctx, target, id.m.identity); err != nil {
		return fixtureFail(fmt.Errorf("stage the target: %w", err))
	}
	sigEnt, _, err := a.TreeGet(ctx, types.InvariantSignaturePath(string(a.RemotePeerID()), capEnt.ContentHash))
	if err != nil {
		return FailCheck("the controller cap's signature is not at the local peer's invariant pointer: " + err.Error())
	}
	cc, err := connectAsKeypair(ctx, a.Addr(), id.c.kp)
	if err != nil {
		return fixtureFail(fmt.Errorf("connect as the controller: %w", err))
	}
	defer cc.Close()
	params, resource, err := tree.CreateGetRequest(target, "entity")
	if err != nil {
		return fixtureFail(err)
	}
	env, _, err := cc.SendExecuteWithCap(ctx, fmt.Sprintf("entity://%s/system/tree", a.RemotePeerID()), "get", params, resource, capEnt, sigEnt, nil)
	if err != nil {
		return fixtureFail(fmt.Errorf("tree:get as the controller: %w", err))
	}
	if st, code, _, _ := extractStatusAndCode(env); st != 200 {
		return FailCheck(fmt.Sprintf("the controller presenting its cap for a tree:get the cap grants answered %d %q; want 200 — a controller cap must be a bearer credential its controller can present (repair set §7.6)", st, code))
	}
	return PassCheck("the controller cap's granter is the local peer, it carries no parent and no minted_under, and its controller's presentation is admitted")
}

func cr76Expiry(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	p, err := cr76MintCaller(a, base)
	if err != nil {
		return fixtureFail(err)
	}
	if conn, err := a.ConnectionCapExpiresAt(); err != nil {
		return fixtureFail(err)
	} else if conn != nil && *conn <= p.exp {
		return fixtureFail(fmt.Errorf("P's expiry %d is not earlier than the handshake token's %d, so the row cannot tell them apart", p.exp, *conn))
	}
	qd := newQD11(ctx, a, base)
	id, err := cr76NewQuorum(ctx, a, qd, "q")
	if err != nil {
		return fixtureFail(err)
	}
	if _, err := mintAndSignControllerCert(ctx, a, identitysdk.NewClient(a), id.q, id.c.identity.ContentHash, one(id.m)); err != nil {
		return fixtureFail(err)
	}
	st, code, cfg, err := cr76Configure(a, p, types.IdentityConfigureRequestData{TrustsQuorum: id.q, ControllerGrants: cr76ControllerGrants(base)})
	if err != nil {
		return fixtureFail(err)
	}
	if st != 200 || len(cfg.LocalPeerToControllerCaps) != 1 {
		return FailCheck(fmt.Sprintf("control: a configure under P trusting Q, with Q's controller cert for C live, answered %d %q with %d caps; want 200 and one cap, so the expiry is not measured", st, code, len(cfg.LocalPeerToControllerCaps)))
	}
	_, cd, err := cr76ReadCap(ctx, a, id.c.identity.ContentHash)
	if err != nil {
		return FailCheck("the configure reported a cap, and none is bound at C's peer→controller path: " + err.Error())
	}
	if f := cr76ExpiryFault(cd, p.exp); f != "" {
		return FailCheck("the controller cap minted at a caller's request: " + f + " (repair set §7.6 rules 1 and 2)")
	}
	return PassCheck(fmt.Sprintf("the controller cap's expires_at %d is no later than P's %d", *cd.ExpiresAt, p.exp))
}

func cr76RevokedArrival(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	qd := newQD11(ctx, a, base)
	// run is one arm on a fresh quorum and a fresh P: configure under P with
	// no controller cert yet (nothing to mint), optionally revoke P, then
	// Q's cert for C arrives. It reports whether C's cap was minted.
	run := func(name string, revoke bool) (bool, cr76Caller, cr76Quorum, *CheckOutcome) {
		fail := func(o CheckOutcome) (bool, cr76Caller, cr76Quorum, *CheckOutcome) {
			return false, cr76Caller{}, cr76Quorum{}, &o
		}
		p, err := cr76MintCaller(a, base)
		if err != nil {
			return fail(fixtureFail(err))
		}
		id, err := cr76NewQuorum(ctx, a, qd, name)
		if err != nil {
			return fail(fixtureFail(err))
		}
		st, code, cfg, err := cr76Configure(a, p, types.IdentityConfigureRequestData{TrustsQuorum: id.q, ControllerGrants: cr76ControllerGrants(base)})
		if err != nil {
			return fail(fixtureFail(err))
		}
		if st != 200 || len(cfg.LocalPeerToControllerCaps) != 0 {
			return fail(FailCheck(fmt.Sprintf("%s: a configure under P trusting Q, before any controller cert, answered %d %q with %d caps; want 200 and none", name, st, code, len(cfg.LocalPeerToControllerCaps))))
		}
		if revoke {
			if ok, why := revokeAtPeer(a, p.leaf, p.chain.included); !ok {
				return fail(fixtureFail(fmt.Errorf("revoke P: %s", why)))
			}
		}
		if _, err := cr76ArriveCert(ctx, a, id); err != nil {
			return fail(fixtureFail(fmt.Errorf("%s: %w", name, err)))
		}
		minted, err := cr76WaitCap(ctx, a, id.c.identity.ContentHash, 2*time.Second)
		if err != nil {
			return fail(fixtureFail(err))
		}
		return minted, p, id, nil
	}

	// The arm: P revoked before the cert arrives. The control runs last,
	// so the peer is left with a live record.
	minted, _, _, out := run("revoked", true)
	if out != nil {
		return *out
	}
	if minted {
		return FailCheck("a configure at a caller's request, the caller's token then revoked, and Q's controller cert arriving by tree:merge: a local peer→controller cap was minted for it — the arrival mint read peer_config without checking its minted_under, so the configure outlived its caller (repair set §7.6 rule 3)")
	}
	minted, p, id, out := run("control", false)
	if out != nil {
		return *out
	}
	if !minted {
		return FailCheck("control: with P not revoked, Q's controller cert arriving by tree:merge minted no local peer→controller cap — the arrival road runs no cap effect (§6.3 phase 2), so the revoked arm proves nothing")
	}
	_, cd, err := cr76ReadCap(ctx, a, id.c.identity.ContentHash)
	if err != nil {
		return fixtureFail(err)
	}
	if f := cr76LinkFault(a, cd, id.c.identity.ContentHash); f != "" {
		return FailCheck("control: the controller cap minted at the arrival: " + f + " (repair set §7.6 rule 2)")
	}
	if f := cr76ExpiryFault(cd, p.exp); f != "" {
		return FailCheck("control: the controller cap minted at the arrival: " + f + " (repair set §7.6 rule 2: no later than peer_config's, which is no later than the caller's)")
	}
	return PassCheck("P revoked → the arriving cert is accepted and no cap is minted; control: P′ live → the cap is minted, with no parent, no minted_under, and expires_at no later than P′'s")
}

// cr76Present is C presenting its controller cap for a tree:get the cap
// grants, at target. It returns the response's status and code.
func cr76Present(ctx context.Context, a *PeerClient, id cr76Quorum, target string) (uint, string, error) {
	capEnt, _, err := cr76ReadCap(ctx, a, id.c.identity.ContentHash)
	if err != nil {
		return 0, "", err
	}
	sigEnt, _, err := a.TreeGet(ctx, types.InvariantSignaturePath(string(a.RemotePeerID()), capEnt.ContentHash))
	if err != nil {
		return 0, "", fmt.Errorf("the controller cap's signature is not at the local peer's invariant pointer: %w", err)
	}
	cc, err := connectAsKeypair(ctx, a.Addr(), id.c.kp)
	if err != nil {
		return 0, "", fmt.Errorf("connect as the controller: %w", err)
	}
	defer cc.Close()
	params, resource, err := tree.CreateGetRequest(target, "entity")
	if err != nil {
		return 0, "", err
	}
	env, _, err := cc.SendExecuteWithCap(ctx, fmt.Sprintf("entity://%s/system/tree", a.RemotePeerID()), "get", params, resource, capEnt, sigEnt, nil)
	if err != nil {
		return 0, "", fmt.Errorf("tree:get as the controller: %w", err)
	}
	st, code, _, _ := extractStatusAndCode(env)
	return st, code, nil
}

func cr76Cascade(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	// No expires_at on P where the handshake token has none: then nothing
	// but revocation can end the cap. Under a token that expires, P carries
	// the token's, and the row still measures the cascade.
	conn, err := a.ConnectionCapExpiresAt()
	if err != nil {
		return fixtureFail(err)
	}
	p, err := cr76MintCallerAt(a, base, conn)
	if err != nil {
		return fixtureFail(err)
	}
	qd := newQD11(ctx, a, base)
	id, err := cr76NewQuorum(ctx, a, qd, "q")
	if err != nil {
		return fixtureFail(err)
	}
	if _, err := mintAndSignControllerCert(ctx, a, identitysdk.NewClient(a), id.q, id.c.identity.ContentHash, one(id.m)); err != nil {
		return fixtureFail(err)
	}
	st, code, cfg, err := cr76Configure(a, p, types.IdentityConfigureRequestData{TrustsQuorum: id.q, ControllerGrants: cr76ControllerGrants(base)})
	if err != nil {
		return fixtureFail(err)
	}
	if st != 200 || len(cfg.LocalPeerToControllerCaps) != 1 {
		return FailCheck(fmt.Sprintf("control: a configure under P trusting Q, with Q's controller cert for C live, answered %d %q with %d caps; want 200 and one cap, so the cascade is not measured", st, code, len(cfg.LocalPeerToControllerCaps)))
	}
	target := base + "/" + qd.tag("target")
	if _, err := a.TreePut(ctx, target, id.m.identity); err != nil {
		return fixtureFail(fmt.Errorf("stage the target: %w", err))
	}
	if st, code, err := cr76Present(ctx, a, id, target); err != nil {
		return fixtureFail(err)
	} else if st != 200 {
		return FailCheck(fmt.Sprintf("control: C presenting its controller cap before P is revoked answered %d %q; want 200, so a refusal after the revocation would not be attributable to it", st, code))
	}
	if ok, why := revokeAtPeer(a, p.leaf, p.chain.included); !ok {
		return fixtureFail(fmt.Errorf("revoke P: %s", why))
	}
	// A seat may cascade after the revoke answers.
	var after uint
	var afterCode string
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		if after, afterCode, err = cr76Present(ctx, a, id, target); err != nil || after != 200 || time.Now().After(deadline) {
			break
		}
	}
	// Leave a live record: a fresh P′ configures the same quorum.
	if p2, perr := cr76MintCaller(a, base); perr == nil {
		_, _, _, _ = cr76Configure(a, p2, types.IdentityConfigureRequestData{TrustsQuorum: id.q, ControllerGrants: cr76ControllerGrants(base)})
	}
	if err != nil {
		return fixtureFail(err)
	}
	if after == 200 {
		return FailCheck("a configure at a caller's request minted C's controller cap; the caller's token P was then revoked, and C presenting the same cap is still admitted (200) — revoking peer_config's minted_under must revoke the controller caps minted from that record (repair set §7.6 item 4, IDENTITY §6.4's cascade)")
	}
	if after != 403 {
		return FailCheck(fmt.Sprintf("C presenting its controller cap after P's revocation answered %d %q; want 403", after, afterCode))
	}
	expiry := "no expires_at"
	if conn != nil {
		expiry = "the handshake token's expires_at"
	}
	return PassCheck(fmt.Sprintf("P (%s) configures and C's cap is admitted; P revoked → C's cap refused 403 %q", expiry, afterCode))
}

func cr78NoSeed(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	path := identity.PeerConfigPath
	read := func() (hash.Hash, bool, error) {
		absent, err := mintFrameAbsent(ctx, a, path)
		if err != nil || absent {
			return hash.Hash{}, false, err
		}
		got, _, err := a.TreeGet(ctx, path)
		if err != nil {
			return hash.Hash{}, false, err
		}
		ent, err := entity.NewEntity(got.Type, got.Data)
		return ent.ContentHash, err == nil, err
	}
	before, had, err := read()
	if err != nil {
		return fixtureFail(fmt.Errorf("read peer_config: %w", err))
	}
	var beforeEnt entity.Entity
	if had {
		if beforeEnt, _, err = a.TreeGet(ctx, path); err != nil {
			return fixtureFail(err)
		}
	}
	qd := newQD11(ctx, a, base)
	// Arm 1, with a record bound (when the peer has one): unchanged.
	if had {
		if _, err := cr76NewQuorum(ctx, a, qd, "with-record"); err != nil {
			return fixtureFail(err)
		}
		now, has, err := read()
		if err != nil {
			return fixtureFail(err)
		}
		if !has || now != before {
			return FailCheck("create_quorum on a peer with a peer_config changed the record (repair set §7.8: the trust anchor has one writer, configure)")
		}
		if st, err := a.TreeRemove(ctx, path); err != nil || st != 200 {
			return fixtureFail(fmt.Errorf("remove peer_config to drive the fresh arm: %d %v", st, err))
		}
	}
	restore := func() error {
		if !had {
			return nil
		}
		if _, err := a.TreePut(ctx, path, beforeEnt); err != nil {
			return fmt.Errorf("put peer_config back: %w", err)
		}
		if now, has, err := read(); err != nil || !has || now != before {
			return fmt.Errorf("peer_config is not what it was before the row (%v)", err)
		}
		return nil
	}
	// Arm 2, no record: create_quorum binds the quorum and leaves it unbound.
	_, cerr := cr76NewQuorum(ctx, a, qd, "fresh")
	_, has, rerr := read()
	if err := restore(); err != nil {
		return FailCheck("the record could not be put back, and later rows read it: " + err.Error())
	}
	if cerr != nil {
		return fixtureFail(cerr)
	}
	if rerr != nil {
		return fixtureFail(rerr)
	}
	if has {
		return FailCheck("create_quorum on a peer with no peer_config bound system/identity/peer-config — the seed is removed; the trust anchor has one writer, configure (repair set §7.8)")
	}
	if had {
		return PassCheck("create_quorum with a record → unchanged; with none → peer-config stays unbound; record put back")
	}
	return PassCheck("create_quorum with no record → peer-config stays unbound (the peer had none, so the with-a-record arm did not run)")
}
