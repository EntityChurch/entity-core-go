package identity

import (
	"context"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/quorum"
)

// Companion DRAFT 15's §4 rows for items 49, 50, 54 and 55, in-process at a
// contact (and at an identity's agent) that holds the quorums' chains. The
// attacker is a second identity's quorum, Q′. In item 54's and 55's attacks
// the hostile statements are well-formed and verify: each fixture asserts
// that, so a row cannot pass because the attack was malformed.

// victim is an identity: quorum Q over a, its handle hk, Q's controller cert
// for hk, and Q's publish naming hk, signed by a and by hk — seeded.
type victim struct {
	q    hash.Hash
	a    key
	hk   key
	cert hash.Hash
	pub  hash.Hash
}

func (s *contactSeat) victim(seed byte) victim {
	s.t.Helper()
	v := victim{a: s.k(seed), hk: s.k(seed + 1)}
	v.q = s.quorumOf(v.a)
	v.cert = s.handleCert(v.q, v.hk.id.ContentHash, v.a)
	v.pub = s.publish(v.q, []key{v.a}, nil, v.hk.id.ContentHash, v.a, v.hk)
	if s.h.seedContactsCache(v.q) != v.pub {
		s.t.Fatal("fixture: the victim's publish, signed by its handle, did not seed")
	}
	return v
}

// lifecycle binds a lifecycle event of kind by attesting over target,
// attested to attested, signed by signedBy.
func (s *contactSeat) lifecycle(kind string, attesting, attested, target hash.Hash, oldHandle *hash.Hash, signedBy ...key) (hash.Hash, types.AttestationData) {
	var props map[string]cbor.RawMessage
	switch kind {
	case types.KindIdentityRotationRecovery:
		props, _ = types.EncodeProperties(types.IdentityRotationRecoveryProperties{Kind: kind, TargetCert: target, OldHandle: oldHandle})
	case types.KindIdentityRotationHandoff:
		props, _ = types.EncodeProperties(types.IdentityRotationHandoffProperties{Kind: kind, TargetCert: target})
	case types.KindIdentityRetirement:
		props, _ = types.EncodeProperties(types.IdentityRetirementProperties{Kind: kind, TargetCert: target})
	}
	a := types.AttestationData{Attesting: attesting, Attested: attested, Properties: props}
	h := s.put(a)
	for _, k := range signedBy {
		s.sign(k.kp, k.id, h)
	}
	return h, a
}

// applies: identity_verify_cert, then this reader's anchor (item 55).
func (s *contactSeat) applies(h hash.Hash, a types.AttestationData) error {
	if err := IdentityVerifyCert(s.cs, s.li, s.h.selfPeer(), s.att.Index(), s.q, h, a); err != nil {
		return err
	}
	if r := lifecycleApplies(nil, s.cs, s.li, s.h.selfPeer(), s.att.Index(), s.q, h, a); r != nil {
		return r
	}
	return nil
}

func (s *contactSeat) trusts(q hash.Hash) {
	ent, err := types.IdentityPeerConfigData{TrustsQuorum: q}.ToEntity()
	if err != nil {
		s.t.Fatal(err)
	}
	bindConfiguredPeerConfig(s.t, s.cs, s.li, s.h.selfPeer(), ent)
}

func (s *contactSeat) revokePublish(q, p hash.Hash, signedBy key) {
	h := s.put(revocationOf(q, p))
	s.sign(signedBy.kp, signedBy.id, h)
}

// Item 49: a recovery passes both anchors. A contact holding U (S → [N]) and
// a cached publish naming S receives a recovery signed by S only → refused.
// Control: signed by K of N and K of S → accepted. A recovery signed by N
// only, at a contact holding the republish naming N and no U → refused.
func TestCompanionD15_ARecoveryPassesBothAnchors(t *testing.T) {
	s := newContactSeat(t)
	v := s.victim(0x10)
	n := s.k(0x12)
	s.update(v.q, n, v.a)
	old := v.hk.id.ContentHash
	rh, ra := s.lifecycle(types.KindIdentityRotationRecovery, v.q, s.k(0x13).id.ContentHash, v.cert, &old, v.a)
	if err := s.applies(rh, ra); err == nil {
		t.Fatal("a recovery signed by the retired set S only was accepted")
	}
	rh, ra = s.lifecycle(types.KindIdentityRotationRecovery, v.q, s.k(0x14).id.ContentHash, v.cert, &old, v.a, n)
	if err := s.applies(rh, ra); err != nil {
		t.Fatalf("control: a recovery signed by K of N and K of S refused: %v", err)
	}

	s = newContactSeat(t)
	v = s.victim(0x10)
	n = s.k(0x12)
	old = v.hk.id.ContentHash
	re := s.publish(v.q, []key{n}, &v.pub, old, v.a)
	if s.h.seedContactsCache(v.q) != re {
		t.Fatal("fixture: the republish naming N did not move the anchor along its chain")
	}
	rh, ra = s.lifecycle(types.KindIdentityRotationRecovery, v.q, s.k(0x15).id.ContentHash, v.cert, &old, n)
	if err := s.applies(rh, ra); err == nil {
		t.Fatal("a recovery signed by N only, at a contact holding no update, was accepted")
	}
}

// Item 50: a revoked publish is no head. P1 <- P2, P2 revoked by the quorum
// → no head, and P1 does not seed. Control: P3 continuing P1 → P3 is the
// head, and no fork.
func TestCompanionD15_ARevokedPublishIsNoHead(t *testing.T) {
	s := newContactSeat(t)
	a, hk := s.k(0x20), s.k(0x21)
	q := s.quorumOf(a)
	h := hk.id.ContentHash
	p1 := s.publish(q, []key{a}, nil, h, a, hk)
	p2 := s.publish(q, []key{a}, &p1, h, a, hk)
	s.revokePublish(q, p2, a)
	if !s.q.PublishRevoked(q, p2) {
		t.Fatal("fixture: P2's revocation does not count as the quorum's")
	}
	if hd, err := s.q.PublishHead(context.Background(), q, 0); err != nil || hd != nil {
		t.Fatalf("P1 <- P2 with P2 revoked has a head (%v, %v)", hd, err)
	}
	if s.h.seedContactsCache(q); !s.cached(h).IsZero() {
		t.Fatal("a chain with no head seeded")
	}
	p3 := s.publish(q, []key{a, s.k(0x22)}, &p1, h, a, hk) // differs from P2, which names [a]
	if hd, err := s.q.PublishHead(context.Background(), q, 0); err != nil || hd == nil || hd.Hash != p3 {
		t.Fatalf("control: P3 continuing P1 is not the sole head (%v, %v)", hd, err)
	}
}

// Item 50: a revoked anchor is dead, not absent. A contact whose cached P2
// is revoked → every recovery refused, and a first publish by the same
// quorum, anchored at C but without the handle's signature, does not replace
// it. Control: once the handle signs that head, it does.
func TestCompanionD15_ARevokedAnchorIsDead(t *testing.T) {
	s := newContactSeat(t)
	v := s.victim(0x30)
	old := v.hk.id.ContentHash
	p2 := s.publish(v.q, []key{v.a}, &v.pub, old, v.a, v.hk)
	if s.h.seedContactsCache(v.q) != p2 {
		t.Fatal("fixture: P2 did not move the anchor along its chain")
	}
	s.revokePublish(v.q, p2, v.a)
	rh, ra := s.lifecycle(types.KindIdentityRotationRecovery, v.q, s.k(0x32).id.ContentHash, v.cert, &old, v.a)
	if IdentityVerifyCert(s.cs, s.li, s.h.selfPeer(), s.att.Index(), s.q, rh, ra) != nil {
		t.Fatal("fixture: the recovery does not verify")
	}
	if err := s.applies(rh, ra); err == nil {
		t.Fatal("a recovery against a dead anchor was accepted")
	}
	// A first publish anchored at C: after U the current set is [n], so F
	// naming [n] is the head (P1 and P2 no longer verify).
	n := s.k(0x33)
	s.update(v.q, n, v.a)
	f := s.publish(v.q, []key{n}, nil, old, n)
	if hd, err := s.q.PublishHead(context.Background(), v.q, 0); err != nil || hd == nil || hd.Hash != f {
		t.Fatalf("fixture: F is not the head (%v, %v)", hd, err)
	}
	if s.h.seedContactsCache(v.q); s.cached(old) != p2 {
		t.Fatal("a first publish without the handle's signature replaced a dead entry")
	}
	s.sign(v.hk.kp, v.hk.id, f)
	if s.h.seedContactsCache(v.q); s.cached(old) != f {
		t.Fatal("control: the quorum's head, signed by the handle, did not replace the dead entry")
	}
}

// Item 54: a quorum cannot name a handle alone. Q′ certifies h as its
// controller and publishes for h, without h's signature, to a contact with
// no entry for h → nothing is seeded, and Q′'s recovery of h is refused.
// Control: the same publish by h's own quorum, with h's signature → seeded.
func TestCompanionD15_AQuorumCannotNameAHandleAlone(t *testing.T) {
	s := newContactSeat(t)
	a, b, hk := s.k(0x40), s.k(0x41), s.k(0x42)
	q, qq := s.quorumOf(a), s.quorumOf(b)
	h := hk.id.ContentHash
	hostile := s.handleCert(qq, h, b)
	if err := IdentityVerifyCert(s.cs, s.li, s.h.selfPeer(), s.att.Index(), s.q, hostile, s.load(hostile)); err != nil {
		t.Fatalf("fixture: Q′'s cert for h does not verify: %v", err)
	}
	hp := s.publish(qq, []key{b}, nil, h, b)
	if hd, err := s.q.PublishHead(context.Background(), qq, 0); err != nil || hd == nil || hd.Hash != hp {
		t.Fatal("fixture: Q′'s publish is not the head of its chain")
	}
	if s.h.seedContactsCache(qq); !s.cached(h).IsZero() {
		t.Fatal("Q′'s publish, which h never signed, seeded h's empty entry")
	}
	rh, ra := s.lifecycle(types.KindIdentityRotationRecovery, qq, b.id.ContentHash, hostile, &h, b, b)
	if err := s.applies(rh, ra); err == nil {
		t.Fatal("Q′'s recovery of h was accepted")
	}
	p := s.publish(q, []key{a}, nil, h, a, hk)
	if s.h.seedContactsCache(q) != p {
		t.Fatal("control: h's own quorum's publish, signed by h, did not seed")
	}
}

// Item 54, the four-key shape: Q's publish signed by the identifier key, at
// a contact that holds no identifier cert → seeded.
func TestCompanionD15_AFourKeyIdentitySeeds(t *testing.T) {
	s := newContactSeat(t)
	a, ik := s.k(0x48), s.k(0x49)
	q := s.quorumOf(a)
	p := s.publish(q, []key{a}, nil, ik.id.ContentHash, a, ik)
	if s.h.seedContactsCache(q) != p {
		t.Fatal("a publish signed by its identifier key did not seed at a contact holding no identifier cert")
	}
}

// Item 54: the entry follows its handle. After a verified handoff k0 → k1 at
// a contact with Q's publish cached for k0, Q's recovery naming old_handle =
// k1 → accepted. A handoff onto a k1 that Q′ pre-seeded → the entry for k1
// is Q's. A handoff of a dead entry → the entry for k1 is dead.
func TestCompanionD15_TheEntryFollowsItsHandle(t *testing.T) {
	for _, tc := range []struct {
		name               string
		preseed, deadFirst bool
	}{{"plain", false, false}, {"onto a pre-seeded k1", true, false}, {"of a dead entry", false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			s := newContactSeat(t)
			v := s.victim(0x50)
			k0, k1 := v.hk, s.k(0x52)
			if tc.preseed {
				b, bk := s.k(0x53), s.k(0x54)
				qq := s.quorumOf(b)
				hp := s.publish(qq, []key{b}, nil, k1.id.ContentHash, b, k1)
				if s.h.seedContactsCache(qq) != hp {
					t.Fatal("fixture: Q′'s pre-seed of k1 did not take")
				}
				_ = bk
			}
			if tc.deadFirst {
				s.revokePublish(v.q, v.pub, v.a)
			}
			hh, ha := s.lifecycle(types.KindIdentityRotationHandoff, k0.id.ContentHash, k1.id.ContentHash, v.cert, nil, k0, k1)
			if err := s.applies(hh, ha); err != nil {
				t.Fatalf("fixture: the handoff k0 → k1 is not applied: %v", err)
			}
			if moved, _ := followHandle(s.cs, s.li, hh, ha); !moved || s.cached(k1.id.ContentHash) != v.pub {
				t.Fatal("after a verified handoff the entry for k1 is not Q's publish")
			}
			if tc.deadFirst {
				if !entryDead(s.cs, s.q, s.cached(k1.id.ContentHash)) {
					t.Fatal("a handoff of a dead entry left k1's entry live")
				}
				return
			}
			k1h := k1.id.ContentHash
			rh, ra := s.lifecycle(types.KindIdentityRotationRecovery, v.q, s.k(0x55).id.ContentHash, hh, &k1h, v.a)
			if err := s.applies(rh, ra); err != nil {
				t.Fatalf("Q's recovery naming old_handle = k1 after the handoff refused: %v", err)
			}
		})
	}
}

// Item 54, seeding by recovery: Q′ recovers its own cert onto the victim's
// key w without w's signature → no entry for w, and Q′'s later recovery
// naming old_handle = w → refused. Control: with w's signature over the
// recovery, the entry follows.
func TestCompanionD15_ARecoveryMovesTheEntryOnlyWhereTheNewKeySigned(t *testing.T) {
	s := newContactSeat(t)
	b, bh := s.k(0x60), s.k(0x61)
	qq := s.quorumOf(b)
	cert := s.handleCert(qq, bh.id.ContentHash, b)
	if p := s.publish(qq, []key{b}, nil, bh.id.ContentHash, b, bh); s.h.seedContactsCache(qq) != p {
		t.Fatal("fixture: Q′'s own handle did not seed")
	}
	w := s.k(0x62)
	old := bh.id.ContentHash
	rh, ra := s.lifecycle(types.KindIdentityRotationRecovery, qq, w.id.ContentHash, cert, &old, b)
	if err := s.applies(rh, ra); err != nil {
		t.Fatalf("fixture: Q′'s recovery of its own cert is not applied: %v", err)
	}
	if moved, _ := followHandle(s.cs, s.li, rh, ra); moved || !s.cached(w.id.ContentHash).IsZero() {
		t.Fatal("a recovery without its attested key's signature seeded that key's entry")
	}
	wh := w.id.ContentHash
	r2, a2 := s.lifecycle(types.KindIdentityRotationRecovery, qq, s.k(0x63).id.ContentHash, rh, &wh, b)
	if err := s.applies(r2, a2); err == nil {
		t.Fatal("Q′'s recovery naming old_handle = w, which never consented, was accepted")
	}
	s.sign(w.kp, w.id, rh)
	if moved, _ := followHandle(s.cs, s.li, rh, ra); !moved || s.cached(wh).IsZero() {
		t.Fatal("control: with w's signature over the recovery, the entry did not follow")
	}
}

// Item 55: a lifecycle event answers to the reader's anchor. A recovery by
// Q′, K-of-N over Q′'s own set, whose target_cert is a cert under Q → refused
// at the identity's agent (trusts_quorum = Q) and at a contact (anchor for
// the handle = Q). The same for a retirement. Control: Q's own → accepted.
func TestCompanionD15_ALifecycleEventAnswersToTheReadersAnchor(t *testing.T) {
	for _, reader := range []string{"agent", "contact"} {
		t.Run(reader, func(t *testing.T) {
			s := newContactSeat(t)
			v := s.victim(0x70)
			if reader == "agent" {
				s.li.Remove(contactsQuorumPublishPath(v.hk.id.ContentHash))
				s.trusts(v.q)
			}
			b := s.k(0x72)
			qq := s.quorumOf(b)
			old := v.hk.id.ContentHash
			for _, kind := range []string{types.KindIdentityRotationRecovery, types.KindIdentityRetirement} {
				var oh *hash.Hash
				if kind == types.KindIdentityRotationRecovery {
					oh = &old
				}
				hh, ha := s.lifecycle(kind, qq, b.id.ContentHash, v.cert, oh, b)
				if err := IdentityVerifyCert(s.cs, s.li, s.h.selfPeer(), s.att.Index(), s.q, hh, ha); err != nil {
					t.Fatalf("fixture: Q′'s %s does not verify: %v", kind, err)
				}
				if r := lifecycleApplies(nil, s.cs, s.li, s.h.selfPeer(), s.att.Index(), s.q, hh, ha); r == nil || r.code != "attestation_not_verified" {
					t.Fatalf("Q′'s %s of a cert under Q was applied at the %s (%v)", kind, reader, r)
				}
				hh, ha = s.lifecycle(kind, v.q, s.k(0x73).id.ContentHash, v.cert, oh, v.a)
				if err := s.applies(hh, ha); err != nil {
					t.Fatalf("control: Q's own %s refused at the %s: %v", kind, reader, err)
				}
			}
		})
	}
}

// Item 55, the root-grinding control: Q′ also certifies the target's issuing
// key as its own controller, so a chain from the target ends at Q′ → Q′'s
// retirement of the target is still refused. And a recovery whose old_handle
// is not target_cert's attested → 400.
func TestCompanionD15_AChainsRootIsNotAnAuthority(t *testing.T) {
	s := newContactSeat(t)
	v := s.victim(0x80)
	s.trusts(v.q)
	b := s.k(0x82)
	qq := s.quorumOf(b)
	agentKey := s.k(0x83)
	agent := s.put(makeIdentityCert(v.hk.id.ContentHash, agentKey.id.ContentHash, types.FunctionAgent, types.ModeInternal))
	s.sign(v.hk.kp, v.hk.id, agent)
	s.handleCert(qq, v.hk.id.ContentHash, b) // Q′ claims the issuing key
	hh, ha := s.lifecycle(types.KindIdentityRetirement, qq, agentKey.id.ContentHash, agent, nil, b)
	if err := IdentityVerifyCert(s.cs, s.li, s.h.selfPeer(), s.att.Index(), s.q, hh, ha); err != nil {
		t.Fatalf("fixture: Q′'s retirement does not verify: %v", err)
	}
	if lifecycleApplies(nil, s.cs, s.li, s.h.selfPeer(), s.att.Index(), s.q, hh, ha) == nil {
		t.Fatal("Q′'s retirement of the victim's agent cert was applied once a chain from it ends at Q′")
	}
	wrong := s.k(0x84).id.ContentHash
	rh, ra := s.lifecycle(types.KindIdentityRotationRecovery, v.q, s.k(0x85).id.ContentHash, v.cert, &wrong, v.a)
	if r := lifecycleApplies(nil, s.cs, s.li, s.h.selfPeer(), s.att.Index(), s.q, rh, ra); r == nil || r.status != 400 {
		t.Fatalf("a recovery whose old_handle is not target_cert's attested → %v, want 400", r)
	}
	missing := makeFakeHash(0x86)
	rh, ra = s.lifecycle(types.KindIdentityRotationRecovery, v.q, s.k(0x87).id.ContentHash, missing, nil, v.a)
	if r := lifecycleApplies(nil, s.cs, s.li, s.h.selfPeer(), s.att.Index(), s.q, rh, ra); r == nil || r.status != 404 || r.code != "attestation_not_found" {
		t.Fatalf("a recovery whose target is not found → %v, want 404 attestation_not_found", r)
	}
}

// Item 55: a retirement's anchor is named, not walked. Q′'s own handle k′ has
// an entry naming Q′. k′ certifies the victim's handle h as a sub-controller,
// and Q′ retires the victim's agent cert (attesting h) → refused at the
// contact, because the entry for h names Q. A handoff whose target Q has
// recovered → not applied.
func TestCompanionD15_ARetirementsAnchorIsNamedNotWalked(t *testing.T) {
	s := newContactSeat(t)
	v := s.victim(0x90)
	b, kq := s.k(0x92), s.k(0x93)
	qq := s.quorumOf(b)
	s.handleCert(qq, kq.id.ContentHash, b)
	if p := s.publish(qq, []key{b}, nil, kq.id.ContentHash, b, kq); s.h.seedContactsCache(qq) != p {
		t.Fatal("fixture: k′'s entry naming Q′ did not seed")
	}
	sub := s.put(makeIdentityCert(kq.id.ContentHash, v.hk.id.ContentHash, types.FunctionController, types.ModeInternal))
	s.sign(kq.kp, kq.id, sub)
	agentKey := s.k(0x94)
	agent := s.put(makeIdentityCert(v.hk.id.ContentHash, agentKey.id.ContentHash, types.FunctionAgent, types.ModeInternal))
	s.sign(v.hk.kp, v.hk.id, agent)
	hh, ha := s.lifecycle(types.KindIdentityRetirement, qq, agentKey.id.ContentHash, agent, nil, b)
	if err := s.applies(hh, ha); err == nil {
		t.Fatal("Q′'s retirement of the victim's agent cert was applied through a chain to k′'s entry")
	}

	old := v.hk.id.ContentHash
	newKey := s.k(0x95)
	rh, ra := s.lifecycle(types.KindIdentityRotationRecovery, v.q, newKey.id.ContentHash, v.cert, &old, v.a)
	if err := s.applies(rh, ra); err != nil {
		t.Fatalf("fixture: Q's recovery of its cert is not applied: %v", err)
	}
	k1 := s.k(0x96)
	ho, hoa := s.lifecycle(types.KindIdentityRotationHandoff, old, k1.id.ContentHash, v.cert, nil, v.hk, k1)
	if err := s.applies(ho, hoa); err == nil {
		t.Fatal("a handoff by the old key of a target Q has recovered was applied")
	}
}

// Item 55 at go's agents, through process_attestation: Q′'s retirement of the
// victim's controller cert does not revoke the victim's local peer→controller
// cap. Until DRAFT 15 it did — the retirement verified K-of-N over Q′, and
// phase 2 revoked the cap.
func TestCompanionD15_ARetirementByAnotherQuorumRevokesNoCap(t *testing.T) {
	s := newContactSeat(t)
	v := s.victim(0xa0)
	s.li.Remove(contactsQuorumPublishPath(v.hk.id.ContentHash))
	s.trusts(v.q)
	capPath := localPeerToControllerCapPath(v.hk.id.ContentHash)
	capEnt, _ := types.CapabilityTokenData{Granter: types.SingleSigGranter(v.a.id.ContentHash), Grantee: v.hk.id.ContentHash}.ToEntity()
	s.cs.Put(capEnt)
	s.li.Set(capPath, capEnt.ContentHash)

	b := s.k(0xa2)
	qq := s.quorumOf(b)
	hh, _ := s.lifecycle(types.KindIdentityRetirement, qq, b.id.ContentHash, v.cert, nil, b)
	path := internalCertPath(hh)
	s.li.Set(path, hh)
	st, code := s.process(path)
	if st != 400 || code != "attestation_not_verified" {
		t.Fatalf("process_attestation of Q′'s retirement → %d %q, want 400 attestation_not_verified", st, code)
	}
	if _, ok := s.li.Get(capPath); !ok {
		t.Fatal("Q′'s retirement revoked the victim's local peer→controller cap")
	}
	hh, _ = s.lifecycle(types.KindIdentityRetirement, v.q, s.k(0xa3).id.ContentHash, v.cert, nil, v.a)
	path = internalCertPath(hh)
	s.li.Set(path, hh)
	if st, code := s.process(path); st != 200 {
		t.Fatalf("control: process_attestation of Q's own retirement → %d %q", st, code)
	}
	if _, ok := s.li.Get(capPath); ok {
		t.Fatal("control: Q's own retirement left the cap bound")
	}
}

// Item 52: one code for every verification failure, §9.4 included — a
// recovery with no cached publish, and one whose cached publish is another
// quorum's, answer process_attestation exactly as a bad signature does.
func TestCompanionD15_AStatementThatDoesNotVerifyIs400(t *testing.T) {
	s := newContactSeat(t)
	v := s.victim(0xb0)
	b := s.k(0xb2)
	qq := s.quorumOf(b)
	old := v.hk.id.ContentHash
	other := s.k(0xb3).id.ContentHash
	unsigned, _ := s.lifecycle(types.KindIdentityRotationRecovery, v.q, s.k(0xb4).id.ContentHash, v.cert, &old)
	foreign, _ := s.lifecycle(types.KindIdentityRotationRecovery, qq, s.k(0xb5).id.ContentHash, v.cert, &old, b)
	otherCert := s.handleCert(v.q, other, v.a)
	uncached, _ := s.lifecycle(types.KindIdentityRotationRecovery, v.q, s.k(0xb6).id.ContentHash, otherCert, &other, v.a)
	for name, h := range map[string]hash.Hash{"a bad signature": unsigned, "another quorum's anchor": foreign, "no cached publish": uncached} {
		path := internalCertPath(h)
		s.li.Set(path, h)
		if st, code := s.process(path); st != 400 || code != "attestation_not_verified" {
			t.Errorf("process_attestation, %s → %d %q, want 400 attestation_not_verified", name, st, code)
		}
	}
}

func (s *contactSeat) load(h hash.Hash) types.AttestationData {
	ref, err := loadAttestationRef(s.cs, h)
	if err != nil {
		s.t.Fatal(err)
	}
	return ref.Data
}

func (s *contactSeat) process(path string) (uint, string) {
	s.t.Helper()
	resp, err := s.h.Handle(context.Background(), &handler.Request{Operation: "process_attestation",
		Context: &handler.HandlerContext{Store: s.cs, LocationIndex: s.li,
			Resource: &types.ResourceTarget{Targets: []string{path}}}})
	if err != nil {
		s.t.Fatal(err)
	}
	if resp.Status == 200 {
		return 200, ""
	}
	var e types.ErrorData
	_ = ecf.Decode(resp.Result.Data, &e)
	return resp.Status, e.Code
}

var _ = quorum.QuorumPath

// A revocation by a quorum verifies as the quorum's statement (K-of-N over
// its set), as identity_verify_cert's step 3 already reads one. go checked
// it as single-sig with no attesting-verifier index, so it never verified;
// item 52's phase 1 on a local revoke is what exposed it. Control: unsigned
// → refused.
func TestCompanionD15_AQuorumsRevocationVerifiesAsItsStatement(t *testing.T) {
	s := newContactSeat(t)
	v := s.victim(0xc0)
	unsigned := s.put(revocationOf(v.q, v.cert))
	if IdentityVerifyCert(s.cs, s.li, s.h.selfPeer(), s.att.Index(), s.q, unsigned, s.load(unsigned)) == nil {
		t.Fatal("control: an unsigned revocation by Q verified")
	}
	rev := revocationOf(v.q, v.cert)
	rev.Properties, _ = types.EncodeProperties(types.RevocationProperties{Kind: types.KindRevocation, Reason: "signed"})
	h := s.put(rev)
	s.sign(v.a.kp, v.a.id, h)
	if err := IdentityVerifyCert(s.cs, s.li, s.h.selfPeer(), s.att.Index(), s.q, h, rev); err != nil {
		t.Fatalf("a revocation K-of-N signed by Q's set does not verify: %v", err)
	}
}

// EXTENSION-IDENTITY §5.1: after a retirement, enumerate_live_* no longer
// returns the retired cert, so configure mints no cap for it. Control:
// before the retirement it does. Another quorum's retirement retires nothing
// (item 55).
func TestCompanionD15_ARetiredControllerIsNotEnumerated(t *testing.T) {
	s := newContactSeat(t)
	v := s.victim(0xd0)
	live := func() bool {
		for _, c := range enumerateLiveControllerCerts(s.cs, s.li, s.h.selfPeer(), s.att.Index(), s.q, v.q).heads {
			if c.ref.Hash == v.cert {
				return true
			}
		}
		return false
	}
	if !live() {
		t.Fatal("control: Q's controller cert is not enumerated before any retirement")
	}
	b := s.k(0xd2)
	qq := s.quorumOf(b)
	s.lifecycle(types.KindIdentityRetirement, qq, v.hk.id.ContentHash, v.cert, nil, b)
	if !live() {
		t.Fatal("Q′'s retirement of Q's controller cert retired it")
	}
	s.lifecycle(types.KindIdentityRetirement, v.q, v.hk.id.ContentHash, v.cert, nil, v.a)
	if live() {
		t.Fatal("Q's own retirement of its controller cert left it enumerated live (§5.1)")
	}
}
