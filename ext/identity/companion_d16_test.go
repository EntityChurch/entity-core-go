package identity

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/attestation"
)

// Companion DRAFT 16's §4 rows for items 56–60, in-process. As in DRAFT 15's
// rows, every hostile statement is asserted to verify in the fixture, so a
// row cannot pass because the attack was malformed.

// agentUnder binds an internal agent cert by issuer for a fresh key, signed
// by issuer.
func (s *contactSeat) agentUnder(issuer key, seed byte) hash.Hash {
	h := s.put(makeIdentityCert(issuer.id.ContentHash, s.k(seed).id.ContentHash, types.FunctionAgent, types.ModeInternal))
	s.sign(issuer.kp, issuer.id, h)
	return h
}

func (s *contactSeat) verifies(h hash.Hash) error {
	return IdentityVerifyCert(s.cs, s.li, s.h.selfPeer(), s.att.Index(), s.q, h, s.load(h))
}

// grindBelow is a quorum Q′ over a fresh key whose public controller cert for
// handle sorts below cert — the walk's lowest-hash pick then finds Q′.
func (s *contactSeat) grindBelow(cert, handle hash.Hash, from byte) (key, hash.Hash) {
	s.t.Helper()
	for seed := from; seed < from+0x40; seed++ {
		b := s.k(seed)
		qq := s.quorumOf(b)
		ent, err := makeIdentityCert(qq, handle, types.FunctionController, types.ModePublic).ToEntity()
		if err != nil {
			s.t.Fatal(err)
		}
		if hashLess(ent.ContentHash, cert) {
			return b, qq
		}
	}
	s.t.Fatal("fixture: no Q′ cert sorts below Q's")
	return key{}, hash.Hash{}
}

// Item 56: a revocation is judged by the reader's anchor. Q′ certifies C, its
// cert of C sorts below Q's, and Q′ revokes agent cert A₁ (attesting C) → A₁
// still verifies at Q's agent and at a contact whose entry for C names Q.
// Control: Q's revocation of A₁ → A₁ does not verify.
func TestCompanionD16_ARevocationIsJudgedByTheReadersAnchor(t *testing.T) {
	for _, reader := range []string{"agent", "contact"} {
		t.Run(reader, func(t *testing.T) {
			s := newContactSeat(t)
			v := s.victim(0x10)
			if reader == "agent" {
				s.li.Remove(contactsQuorumPublishPath(v.hk.id.ContentHash))
				s.trusts(v.q)
			}
			b, qq := s.grindBelow(v.cert, v.hk.id.ContentHash, 0x20)
			hostile := s.handleCert(qq, v.hk.id.ContentHash, b)
			if !hashLess(hostile, v.cert) {
				t.Fatal("fixture: Q′'s cert of C does not sort below Q's")
			}
			if err := s.verifies(hostile); err != nil {
				t.Fatalf("fixture: Q′'s cert of C does not verify: %v", err)
			}
			a1 := s.agentUnder(v.hk, 0x60)
			if err := s.verifies(a1); err != nil {
				t.Fatalf("fixture: A₁ does not verify: %v", err)
			}
			rev := s.put(revocationOf(qq, a1))
			s.sign(b.kp, b.id, rev)
			if err := s.verifies(rev); err != nil {
				t.Fatalf("fixture: Q′'s revocation does not verify as Q′'s: %v", err)
			}
			if err := s.verifies(a1); err != nil {
				t.Fatalf("Q′'s revocation of A₁ counted at the %s: %v", reader, err)
			}
			own := s.put(revocationOf(v.q, a1))
			s.sign(v.a.kp, v.a.id, own)
			if err := s.verifies(a1); err == nil || err.Error() != "authority_revoked" {
				t.Fatalf("control: Q's revocation of A₁ at the %s → %v, want authority_revoked", reader, err)
			}
		})
	}
}

// Item 57: a recovered target holds nothing. After Q's recovery of controller
// C onto C′, at Q's agent: (a) configure's enumeration holds no cert of C and
// holds the recovery, so it mints to C′ and not to C, and the resolver
// answers C′; (b) an agent cert C issues after the recovery does not verify;
// (c) a handoff C → h′ applied before the recovery confers nothing after it.
// Control: before the recovery, each of them holds.
func TestCompanionD16_ARecoveredTargetHoldsNothing(t *testing.T) {
	s := newContactSeat(t)
	v := s.victim(0x30)
	s.trusts(v.q)
	c := v.hk
	hPrime := s.k(0x33)
	old := c.id.ContentHash
	// Fixture trap: the recovery sorts above its target, or the resolver's
	// lowest-hash pick answers C′ whether or not the target ended.
	var cNew key
	for seed := byte(0x80); ; seed++ {
		cNew = s.k(seed)
		props, _ := types.EncodeProperties(types.IdentityRotationRecoveryProperties{Kind: types.KindIdentityRotationRecovery, TargetCert: v.cert, OldHandle: &old})
		ent, _ := types.AttestationData{Attesting: v.q, Attested: cNew.id.ContentHash, Properties: props}.ToEntity()
		if hashLess(v.cert, ent.ContentHash) {
			break
		}
		if seed == 0xff {
			t.Fatal("fixture: no recovery sorts above its target")
		}
	}
	ctx := context.Background()
	resolve := makeIdentityResolvedResolver(s.att, s.q, s.h.selfPeer)
	enumerated := func(h, attested hash.Hash) bool {
		for _, e := range enumerateLiveControllerCerts(s.cs, s.li, s.h.selfPeer(), s.att.Index(), s.q, v.q).heads {
			if e.ref.Hash == h && e.ref.Data.Attested == attested {
				return true
			}
		}
		return false
	}

	ho, hoa := s.lifecycle(types.KindIdentityRotationHandoff, c.id.ContentHash, hPrime.id.ContentHash, v.cert, nil, c, hPrime)
	if err := s.applies(ho, hoa); err != nil {
		t.Fatalf("fixture: the handoff C → h′ is not applied: %v", err)
	}
	underH := s.agentUnder(hPrime, 0x34)
	before := s.agentUnder(c, 0x35)
	for name, h := range map[string]hash.Hash{"an agent cert by h′": underH, "an agent cert by C": before} {
		if err := s.verifies(h); err != nil {
			t.Fatalf("control: before the recovery, %s does not verify: %v", name, err)
		}
	}
	// Repair set §7.12: the handoff moved the function, so before the
	// recovery h′ holds it and Q's cert of C is a link. Until cut G this
	// control read C as the controller here.
	if !enumerated(ho, hPrime.id.ContentHash) || enumerated(v.cert, c.id.ContentHash) {
		t.Fatal("control: before the recovery, the handoff C → h′ is not the holder of controller")
	}
	if k, err := resolve(ctx, v.q, s.cs, s.li, 0); err != nil || k != hPrime.id.ContentHash {
		t.Fatalf("control: before the recovery the resolver → %v, %v; want h′", k, err)
	}

	rh, ra := s.lifecycle(types.KindIdentityRotationRecovery, v.q, cNew.id.ContentHash, v.cert, &old, v.a)
	if err := s.applies(rh, ra); err != nil {
		t.Fatalf("fixture: Q's recovery of C onto C′ is not applied: %v", err)
	}

	// (a) and the control that the recovery keeps the function.
	if enumerated(v.cert, c.id.ContentHash) || enumerated(ho, hPrime.id.ContentHash) {
		t.Error("(a) Q's recovered cert of C, or the handoff descending from it, is still enumerated live: configure mints its key a cap")
	}
	if !enumerated(rh, cNew.id.ContentHash) || !IdentityConfersFunction(s.cs, ra, types.FunctionController) {
		t.Error("(a) control: the recovery is not enumerated as a controller: configure mints C′ no cap")
	}
	if !hashLess(v.cert, rh) {
		t.Fatal("fixture: the recovery does not sort above its target")
	}
	if k, err := resolve(ctx, v.q, s.cs, s.li, 0); err != nil || k != cNew.id.ContentHash {
		t.Errorf("(a) the resolver after the recovery → %v, %v; want C′", k, err)
	}
	// (b)
	after := s.agentUnder(c, 0x36)
	if s.verifies(after) == nil {
		t.Error("(b) an agent cert C issued after the recovery verifies")
	}
	// (c)
	if s.verifies(underH) == nil {
		t.Error("(c) the handoff C → h′ applied before the recovery still confers: h′'s agent cert verifies")
	}
}

// Item 58: the reader's own quorum decides. Identity X (quorum Q, handle h,
// unpublished), and a publish by Q′ signed by h reaches X's agent, seeding an
// entry for h that names Q′ → Q's recovery of h is accepted and Q′'s is
// refused at X's agent. The same for a retirement.
func TestCompanionD16_TheReadersOwnQuorumDecides(t *testing.T) {
	for _, kind := range []string{types.KindIdentityRotationRecovery, types.KindIdentityRetirement} {
		t.Run(kind, func(t *testing.T) {
			s := newContactSeat(t)
			a, hk := s.k(0x40), s.k(0x41)
			q := s.quorumOf(a)
			h := hk.id.ContentHash
			cert := s.handleCert(q, h, a)
			s.trusts(q)
			b := s.k(0x42)
			qq := s.quorumOf(b)
			hostile := s.handleCert(qq, h, b)
			stolen := s.publish(qq, []key{b}, nil, h, b, hk) // the thief holds h
			if s.h.seedContactsCache(qq) != stolen {
				t.Fatal("fixture: Q′'s publish, signed by h, did not seed X's agent's entry for h")
			}
			var oh *hash.Hash
			if kind == types.KindIdentityRotationRecovery {
				oh = &h
			}
			th, ta := s.lifecycle(kind, qq, s.k(0x43).id.ContentHash, hostile, oh, b)
			if err := s.verifies(th); err != nil {
				t.Fatalf("fixture: Q′'s %s does not verify: %v", kind, err)
			}
			if s.applies(th, ta) == nil {
				t.Errorf("Q′'s %s of h was applied at X's agent", kind)
			}
			ownH, ownA := s.lifecycle(kind, q, s.k(0x44).id.ContentHash, cert, oh, a)
			if err := s.applies(ownH, ownA); err != nil {
				t.Errorf("Q's own %s of h was refused at X's agent: %v", kind, err)
			}
		})
	}
}

// Item 59: a dead entry and process_attestation. At a contact whose entry for
// h is dead, Q's retirement of h's cert → applied, and Q's recovery of h →
// refused. process_attestation naming an unbound path → 404
// attestation_not_found, whatever its params carry.
func TestCompanionD16_ADeadEntryAppliesARemoval(t *testing.T) {
	s := newContactSeat(t)
	v := s.victim(0x50)
	s.revokePublish(v.q, v.pub, v.a)
	if !entryDead(s.cs, s.q, s.cached(v.hk.id.ContentHash)) {
		t.Fatal("fixture: the entry for h is not dead")
	}
	old := v.hk.id.ContentHash
	rh, ra := s.lifecycle(types.KindIdentityRotationRecovery, v.q, s.k(0x52).id.ContentHash, v.cert, &old, v.a)
	if s.applies(rh, ra) == nil {
		t.Error("Q's recovery of h was applied at a dead entry")
	}
	th, ta := s.lifecycle(types.KindIdentityRetirement, v.q, s.k(0x53).id.ContentHash, v.cert, nil, v.a)
	if err := s.applies(th, ta); err != nil {
		t.Errorf("Q's retirement of h's cert was refused at a dead entry: %v", err)
	}
	b := s.k(0x54)
	qq := s.quorumOf(b)
	xh, xa := s.lifecycle(types.KindIdentityRetirement, qq, s.k(0x55).id.ContentHash, v.cert, nil, b)
	if s.applies(xh, xa) == nil {
		t.Error("control: Q′'s retirement was applied at Q's dead entry")
	}
	if st, code := s.process(internalCertPath(th)); st != 404 || code != "attestation_not_found" {
		t.Errorf("process_attestation of an unbound path → %d %q, want 404 attestation_not_found", st, code)
	}
}

// Item 60: handle-bearing is function and path. In the four-key shape — Q's
// identifier cert for ik, and an internal controller cert ck issued by ik —
// Q's retirement of the internal controller is judged against the entry for
// the identifier, and applied at a contact holding that entry naming Q.
// Control: Q′'s → refused there.
func TestCompanionD16_HandleBearingIsFunctionAndPath(t *testing.T) {
	s := newContactSeat(t)
	a, ik, ck := s.k(0x70), s.k(0x71), s.k(0x72)
	q := s.quorumOf(a)
	if p := s.publish(q, []key{a}, nil, ik.id.ContentHash, a, ik); s.h.seedContactsCache(q) != p {
		t.Fatal("fixture: the identifier's entry naming Q did not seed")
	}
	ctrl := s.put(makeIdentityCert(ik.id.ContentHash, ck.id.ContentHash, types.FunctionController, types.ModeInternal))
	s.li.Set(internalCertPath(ctrl), ctrl)
	s.sign(ik.kp, ik.id, ctrl)
	ident := s.put(makeIdentityCert(q, ik.id.ContentHash, types.FunctionIdentifier, types.ModeInternal))
	s.sign(a.kp, a.id, ident)

	ctrlRef, _ := loadAttestationRef(s.cs, ctrl)
	identRef, _ := loadAttestationRef(s.cs, ident)
	if handleBearing(s.cs, s.li, ctrlRef) {
		t.Error("an internal controller is handle-bearing")
	}
	if !handleBearing(s.cs, s.li, identRef) {
		t.Error("an identifier cert is not handle-bearing")
	}
	v := s.victim(0x74)
	vRef, _ := loadAttestationRef(s.cs, v.cert)
	if !handleBearing(s.cs, s.li, vRef) {
		t.Error("a public controller cert is not handle-bearing")
	}

	th, ta := s.lifecycle(types.KindIdentityRetirement, q, ck.id.ContentHash, ctrl, nil, a)
	if err := s.verifies(th); err != nil {
		t.Fatalf("fixture: Q's retirement of the internal controller does not verify: %v", err)
	}
	if r := lifecycleApplies(nil, s.cs, s.li, s.h.selfPeer(), s.att.Index(), s.q, th, ta); r != nil {
		t.Errorf("Q's retirement of the internal controller was not applied at a contact holding the identifier's entry: %v", r)
	}
	b := s.k(0x76)
	qq := s.quorumOf(b)
	xh, xa := s.lifecycle(types.KindIdentityRetirement, qq, ck.id.ContentHash, ctrl, nil, b)
	if lifecycleApplies(nil, s.cs, s.li, s.h.selfPeer(), s.att.Index(), s.q, xh, xa) == nil {
		t.Error("control: Q′'s retirement of the internal controller was applied")
	}
	rh, ra := s.lifecycle(types.KindIdentityRotationRecovery, q, s.k(0x77).id.ContentHash, ctrl, nil, a)
	if handleBearing(s.cs, s.li, attestation.AttestationRef{Hash: rh, Data: ra}) {
		t.Error("a recovery of an internal controller is handle-bearing")
	}
}

// Items 52 and 59 together: phase 2a's fail-closed unbind is for a binding
// that ARRIVED (§6.3: cross-peer sync, or any non-local-handler path that
// produces one), and the sync hook runs it. An invoked process_attestation
// produces no binding, so a failure answers the caller and unbinds nothing.
// Until 2026-11-05 go unbound the path on every failure, so any caller
// granted process_attestation could delete an attestation a local create had
// kept bound for its signatures (item 52) by asking during that window
// (py SA-PY-112).
func TestCompanionD16_AnInvokedProcessAttestationUnbindsNothing(t *testing.T) {
	s := newContactSeat(t)
	v := s.victim(0xe0)
	s.trusts(v.q)
	old := v.hk.id.ContentHash
	// Not yet signed: a local create kept it bound and answered 400.
	unsigned, _ := s.lifecycle(types.KindIdentityRotationRecovery, v.q, s.k(0xe1).id.ContentHash, v.cert, &old)
	b := s.k(0xe2)
	foreign, _ := s.lifecycle(types.KindIdentityRetirement, s.quorumOf(b), b.id.ContentHash, v.cert, nil, b)
	for name, h := range map[string]hash.Hash{"verification fails": unsigned, "this reader does not apply it": foreign} {
		path := internalCertPath(h)
		s.li.Set(path, h)
		if st, code := s.process(path); st != 400 || code != "attestation_not_verified" {
			t.Errorf("%s: process_attestation → %d %q, want 400 attestation_not_verified", name, st, code)
		}
		if at, ok := s.li.Get(path); !ok || at != h {
			t.Errorf("%s: an invoked process_attestation unbound %s", name, path)
		}
	}
}
