package identity

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/attestation"
	"go.entitychurch.org/entity-core-go/ext/quorum"
)

// Companion DRAFT 14 item 45: every path IDENTITY derives in service of a
// caller is core §6.8 row 1 — an attestation's tier path, a lifecycle
// event's, publish_attestation's new path — checked under the system/identity
// operation invoked, with IDENTITY's serve bound read from the real manifest.
// Until 2026-11-03 go bound every one of them with no caller check, by its
// own code comment.

type identitySeat struct {
	h        *Handler
	li       store.LocationIndex
	kp       crypto.Keypair
	identity entity.Entity
	callerID entity.Entity
	bound    []types.GrantEntry
}

func newIdentitySeat(t *testing.T) *identitySeat {
	t.Helper()
	kp, _ := crypto.Generate()
	identity, _ := kp.IdentityEntity()
	caller, _ := crypto.Generate()
	callerID, _ := caller.IdentityEntity()
	cs := store.NewMemoryContentStore()
	cs.Put(identity)
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
	att := attestation.NewHandler()
	att.SetupStore(cs, li, kp.PeerID())
	q := quorum.NewHandler()
	q.SetupStore(cs, li, kp.PeerID())
	q.SetupAttestation(att)
	h := NewHandler()
	h.SetupAuthority(kp, identity)
	h.SetupStore(cs, li, kp.PeerID())
	installOwnGrant(t, h)
	if err := h.SetupSubstrate(att, q); err != nil {
		t.Fatal(err)
	}
	return &identitySeat{h: h, li: li, kp: kp, identity: identity, callerID: callerID,
		bound: capability.ServeBound(h.Manifest().MaxScope, types.CapabilityTokenData{}).Grants}
}

// call invokes op as a caller whose capability grants op over resource.
func (s *identitySeat) call(t *testing.T, op string, params entity.Entity, resource string) (uint, string, *handler.Response) {
	t.Helper()
	callerCap, err := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{handlerPattern}},
			Operations: types.CapabilityScope{Include: []string{op}},
			Resources:  types.CapabilityScope{Include: []string{resource}},
		}},
		Granter: types.SingleSigGranter(s.identity.ContentHash),
		Grantee: s.callerID.ContentHash,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	resp, err := s.h.Handle(context.Background(), &handler.Request{Operation: op, Params: params,
		Context: &handler.HandlerContext{Store: s.h.cs, LocationIndex: s.li, LocalPeerID: s.kp.PeerID(),
			AuthorHash: s.callerID.ContentHash, CallerCapability: callerCap,
			HandlerPattern: handlerPattern, ServeBound: s.bound}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status == 200 {
		return 200, "", resp
	}
	var e types.ErrorData
	_ = ecf.Decode(resp.Result.Data, &e)
	return resp.Status, e.Code, resp
}

func fakeHash(b byte) hash.Hash {
	var raw [33]byte
	raw[1] = b
	h, _ := hash.FromBytes(raw[:])
	return h
}

func agentCert(t *testing.T, b byte) types.AttestationData {
	t.Helper()
	props, err := types.EncodeProperties(types.IdentityCertProperties{
		Kind: types.KindIdentityCert, Function: types.FunctionAgent, Mode: types.ModeInternal})
	if err != nil {
		t.Fatal(err)
	}
	return types.AttestationData{Attesting: fakeHash(b), Attested: fakeHash(b + 1), Properties: props}
}

// signedAgentCert is an agent cert issued by a real key k, whose signature
// is bound before the create: a local create runs §6.3 phase 1 (companion
// DRAFT 15 item 52), so a path row's control needs a statement that
// verifies.
func (s *identitySeat) signedAgentCert(t *testing.T, b byte, supersedes ...hash.Hash) types.AttestationData {
	t.Helper()
	var seed [32]byte
	seed[0] = b
	kp := crypto.FromSeed(seed)
	id, err := kp.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	s.h.cs.Put(id)
	signBound := func(kp crypto.Keypair, id entity.Entity, target hash.Hash) {
		sig, err := types.SignatureData{Target: target, Signer: id.ContentHash, Signature: kp.Sign(target.Bytes())}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		s.h.cs.Put(sig)
		s.li.Set(types.InvariantSignaturePath(string(kp.PeerID()), target), sig.ContentHash)
	}
	// The chain an agent cert verifies through: a 1-of-1 quorum over m, and
	// its controller cert for k, signed by m.
	seed[0] = b ^ 0x80
	mkp := crypto.FromSeed(seed)
	mid, _ := mkp.IdentityEntity()
	s.h.cs.Put(mid)
	qEnt, _ := types.QuorumData{Signers: []hash.Hash{mid.ContentHash}, Threshold: 1}.ToEntity()
	s.h.cs.Put(qEnt)
	s.li.Set(quorum.QuorumPath(qEnt.ContentHash), qEnt.ContentHash)
	ctrl := makeIdentityCert(qEnt.ContentHash, id.ContentHash, types.FunctionController, types.ModePublic)
	ctrlEnt, _ := ctrl.ToEntity()
	s.h.cs.Put(ctrlEnt)
	s.h.att.Index().Add(ctrlEnt.ContentHash, ctrl)
	s.li.Set(publicCertPath(ctrlEnt.ContentHash), ctrlEnt.ContentHash)
	signBound(mkp, mid, ctrlEnt.ContentHash)

	a := agentCert(t, b)
	a.Attesting = id.ContentHash
	if len(supersedes) > 0 {
		a.Supersedes = &supersedes[0]
	}
	ent, _ := a.ToEntity()
	signBound(kp, id, ent.ContentHash)
	return a
}

// A create_attestation by a caller whose grant does not cover the derived
// tier path → 403, and nothing is bound (item 45's §4 row). Control: a grant
// over system/identity/* → 200, bound at the internal tier.
func TestCreateAttestationChecksTheDerivedTierPath(t *testing.T) {
	s := newIdentitySeat(t)
	a := s.signedAgentCert(t, 0x10)
	ent, _ := a.ToEntity()
	params, _ := types.IdentityCreateAttestationRequestData{AttestationData: a}.ToEntity()
	if st, code, _ := s.call(t, "create_attestation", params, "system/identity/public/*"); st != 403 || code != "capability_denied" {
		t.Fatalf("create_attestation holding only the public tier → %d %q, want 403 capability_denied", st, code)
	}
	if _, bound := s.li.Get(internalCertPath(ent.ContentHash)); bound {
		t.Fatal("a refused create_attestation bound the attestation")
	}
	if st, code, _ := s.call(t, "create_attestation", params, "system/identity/*"); st != 200 {
		t.Fatalf("control: create_attestation holding system/identity/* → %d %q, want 200", st, code)
	}
	if _, bound := s.li.Get(internalCertPath(ent.ContentHash)); !bound {
		t.Fatal("control: the attestation is not bound at its internal tier path")
	}
}

// publish_attestation's new path is the caller's access: a grant over the
// internal tier only → 403, and the cert has not moved. Control: a grant
// over system/identity/* → 200, moved to the public tier.
func TestPublishAttestationChecksTheNewPath(t *testing.T) {
	s := newIdentitySeat(t)
	a := s.signedAgentCert(t, 0x20)
	ent, _ := a.ToEntity()
	cp, _ := types.IdentityCreateAttestationRequestData{AttestationData: a}.ToEntity()
	if st, code, _ := s.call(t, "create_attestation", cp, "system/identity/*"); st != 200 {
		t.Fatalf("fixture: create_attestation → %d %q", st, code)
	}
	pp, _ := types.IdentityPublishAttestationRequestData{AttestationHash: ent.ContentHash, NewMode: types.ModePublic}.ToEntity()
	if st, code, _ := s.call(t, "publish_attestation", pp, "system/identity/internal/*"); st != 403 || code != "capability_denied" {
		t.Fatalf("publish_attestation holding only the internal tier → %d %q, want 403 capability_denied", st, code)
	}
	if _, bound := s.li.Get(publicCertPath(ent.ContentHash)); bound {
		t.Fatal("a refused publish_attestation bound the new path")
	}
	if _, bound := s.li.Get(internalCertPath(ent.ContentHash)); !bound {
		t.Fatal("a refused publish_attestation moved the cert off its old path")
	}
	if st, code, _ := s.call(t, "publish_attestation", pp, "system/identity/*"); st != 200 {
		t.Fatalf("control: publish_attestation holding system/identity/* → %d %q, want 200", st, code)
	}
	if _, bound := s.li.Get(publicCertPath(ent.ContentHash)); !bound {
		t.Fatal("control: the cert is not at its public tier path")
	}
}

// supersede_attestation's derived tier path is the caller's access too.
func TestSupersedeAttestationChecksTheDerivedTierPath(t *testing.T) {
	s := newIdentitySeat(t)
	a := s.signedAgentCert(t, 0x30)
	prev, _ := a.ToEntity()
	cp, _ := types.IdentityCreateAttestationRequestData{AttestationData: a}.ToEntity()
	if st, code, _ := s.call(t, "create_attestation", cp, "system/identity/*"); st != 200 {
		t.Fatalf("fixture: create_attestation → %d %q", st, code)
	}
	next := s.signedAgentCert(t, 0x32, prev.ContentHash)
	nextEnt, _ := next.ToEntity()
	sp, _ := types.IdentitySupersedeAttestationRequestData{AttestationData: next}.ToEntity()
	if st, code, _ := s.call(t, "supersede_attestation", sp, "system/identity/public/*"); st != 403 || code != "capability_denied" {
		t.Fatalf("supersede_attestation holding only the public tier → %d %q, want 403 capability_denied", st, code)
	}
	if _, bound := s.li.Get(internalCertPath(nextEnt.ContentHash)); bound {
		t.Fatal("a refused supersede_attestation bound the successor")
	}
	if st, code, _ := s.call(t, "supersede_attestation", sp, "system/identity/*"); st != 200 {
		t.Fatalf("control: supersede_attestation holding system/identity/* → %d %q, want 200", st, code)
	}
}

// Companion DRAFT 15 item 52: a local create runs §6.3 phase 1. An
// identity-cert whose signature does not verify → 400
// attestation_not_verified, and the binding stays (phase 2a is skipped for a
// local create; the caller re-submits or rolls back). Control: the same
// request with the signature present → 200.
func TestCreateAttestationAnswers400ForAStatementThatDoesNotVerify(t *testing.T) {
	s := newIdentitySeat(t)
	signed := s.signedAgentCert(t, 0x40)
	unsigned := signed
	unsigned.Attested = fakeHash(0x4f) // same issuer, a statement nobody signed
	ent, _ := unsigned.ToEntity()
	params, _ := types.IdentityCreateAttestationRequestData{AttestationData: unsigned}.ToEntity()
	if st, code, _ := s.call(t, "create_attestation", params, "system/identity/*"); st != 400 || code != "attestation_not_verified" {
		t.Fatalf("create_attestation of an unsigned cert → %d %q, want 400 attestation_not_verified", st, code)
	}
	if _, bound := s.li.Get(internalCertPath(ent.ContentHash)); !bound {
		t.Fatal("a local create that did not verify was unbound (phase 2a is skipped for a local create)")
	}
	params, _ = types.IdentityCreateAttestationRequestData{AttestationData: signed}.ToEntity()
	if st, code, _ := s.call(t, "create_attestation", params, "system/identity/*"); st != 200 {
		t.Fatalf("control: create_attestation of the signed cert → %d %q, want 200", st, code)
	}
}

// Item 51: publish_attestation's old path is the caller's access too. A
// caller whose grant covers the target tier and not the current one → 403,
// and the attestation is bound at its old path only. Control: a grant over
// both → 200, bound at the new path only.
func TestPublishAttestationChecksTheOldPath(t *testing.T) {
	s := newIdentitySeat(t)
	a := s.signedAgentCert(t, 0x50)
	ent, _ := a.ToEntity()
	cp, _ := types.IdentityCreateAttestationRequestData{AttestationData: a}.ToEntity()
	if st, code, _ := s.call(t, "create_attestation", cp, "system/identity/*"); st != 200 {
		t.Fatalf("fixture: create_attestation → %d %q", st, code)
	}
	pp, _ := types.IdentityPublishAttestationRequestData{AttestationHash: ent.ContentHash, NewMode: types.ModePublic}.ToEntity()
	if st, code, _ := s.call(t, "publish_attestation", pp, "system/identity/public/*"); st != 403 || code != "capability_denied" {
		t.Fatalf("publish_attestation holding only the target tier → %d %q, want 403 capability_denied", st, code)
	}
	if _, bound := s.li.Get(publicCertPath(ent.ContentHash)); bound {
		t.Fatal("a refused move bound the new path")
	}
	if _, bound := s.li.Get(internalCertPath(ent.ContentHash)); !bound {
		t.Fatal("a refused move unbound the old path")
	}
	if st, code, _ := s.call(t, "publish_attestation", pp, "system/identity/*"); st != 200 {
		t.Fatalf("control: publish_attestation holding both tiers → %d %q, want 200", st, code)
	}
	if _, bound := s.li.Get(internalCertPath(ent.ContentHash)); bound {
		t.Fatal("control: still bound at the old path after the move")
	}
	if _, bound := s.li.Get(publicCertPath(ent.ContentHash)); !bound {
		t.Fatal("control: not bound at the new path")
	}

	// Back to internal: the cert's mode property says internal, and it is
	// bound at public. Reading old_path off the property made this a no-op.
	back, _ := types.IdentityPublishAttestationRequestData{AttestationHash: ent.ContentHash, NewMode: types.ModeInternal}.ToEntity()
	if st, code, _ := s.call(t, "publish_attestation", back, "system/identity/*"); st != 200 {
		t.Fatalf("move back to internal → %d %q", st, code)
	}
	if _, bound := s.li.Get(publicCertPath(ent.ContentHash)); bound {
		t.Fatal("a move back to the declared tier left the cert at public")
	}
	if _, bound := s.li.Get(internalCertPath(ent.ContentHash)); !bound {
		t.Fatal("a move back to the declared tier did not bind it there")
	}

	// The same mode is a no-op: 200, and still bound.
	if st, code, _ := s.call(t, "publish_attestation", back, "system/identity/*"); st != 200 {
		t.Fatalf("a move to the current mode → %d %q, want 200", st, code)
	}
	if _, bound := s.li.Get(internalCertPath(ent.ContentHash)); !bound {
		t.Fatal("a move to the current mode removed the attestation")
	}

	// new_path is checked before phase 1 answers: a caller whose grant does
	// not reach the target tier gets 403 whether or not the attestation
	// exists.
	absent, _ := types.IdentityPublishAttestationRequestData{AttestationHash: fakeHash(0x5f), NewMode: types.ModePublic}.ToEntity()
	if st, code, _ := s.call(t, "publish_attestation", absent, "system/identity/internal/*"); st != 403 || code != "capability_denied" {
		t.Fatalf("publish_attestation of an absent attestation, target tier not granted → %d %q, want 403", st, code)
	}
}

// Item 53: configure whose trusts_quorum names no quorum → 404
// quorum_not_found, a row of IDENTITY's table.
func TestConfigureNamingAnAbsentQuorumIs404(t *testing.T) {
	s := newIdentitySeat(t)
	_, err := Startup(context.Background(), s.h.cs, s.li, s.h.selfPeer(), s.h.att, s.h.q, s.kp, s.identity,
		types.IdentityConfigureRequestData{TrustsQuorum: fakeHash(0x60)})
	ce, ok := err.(*configureErr)
	if !ok || ce.code != 404 || ce.kind != "quorum_not_found" {
		t.Fatalf("configure naming an absent quorum → %v, want 404 quorum_not_found", err)
	}
}
