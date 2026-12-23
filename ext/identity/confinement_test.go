package identity

import (
	"strings"
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// §9.2 as the identity repair set §7.1 scopes it. Read literally, §9.2
// refused every public agent cert the three-key controller signs and every
// handoff of the handle (§4.1, §4.3), because in the three-key default the
// controller IS the handle. The ruled set is the controllers that are not
// handle-bearing (item 60), certified by the reader's own anchor (item 55),
// and an ended one stays in it. Each arm is an arrival at the identity's own
// agent (trusts_quorum = Q), judged by identity's tree hook.

type bindAt = struct {
	path string
	h    hash.Hash
}

func confinementSeat(t *testing.T) (*contactSeat, func(path string, h hash.Hash) bool) {
	s, li := newHookedContactSeat(t)
	li.AddNamedSyncHook("identity/process-attestation", s.h.OnTreeChange)
	arrive := func(path string, h hash.Hash) bool {
		mergeInOrder(t, s, true, []bindAt{{path, h}})
		got, ok := li.Get(path)
		return ok && got == h
	}
	return s, arrive
}

// The three-key default: Q certifies controller key c at public/ (c is the
// handle). A public agent cert c signs, and a handoff of c's cert, are kept.
func TestConfinement_ThreeKeyControllerSignsUnderPublic(t *testing.T) {
	s, arrive := confinementSeat(t)
	a, c, k1 := s.k(0x71), s.k(0x72), s.k(0x73)
	q := s.quorumOf(a)
	s.trusts(q)
	cert := s.put(makeIdentityCert(q, c.id.ContentHash, types.FunctionController, types.ModePublic))
	s.sign(a.kp, a.id, cert)
	if !arrive(publicCertPath(cert), cert) {
		t.Fatal("fixture: Q's public controller cert was refused")
	}
	agent := s.put(makeIdentityCert(c.id.ContentHash, s.k(0x74).id.ContentHash, types.FunctionAgent, types.ModePublic))
	s.sign(c.kp, c.id, agent)
	if !arrive(publicCertPath(agent), agent) {
		t.Errorf("a public agent cert signed by the three-key controller was refused: it is the handle, not confined (repair set §7.1); verifies: %v", s.verifies(agent))
	}
	ho, _ := s.lifecycle(types.KindIdentityRotationHandoff, c.id.ContentHash, k1.id.ContentHash, cert, nil, c, k1)
	if !arrive(publicCertPath(ho), ho) {
		t.Errorf("a handoff of the three-key handle, signed by both keys, was refused (§4.3; repair set §7.1)")
	}
}

// The four-key shape: Q certifies controller c at internal/, and c certifies
// identifier i at internal/ (§4.1). A public agent cert signed by c is
// refused; signed by i, kept. A retired c stays in the set — its agent cert
// fails its chain anyway, so the arm asks the set. A controller cert for i
// from a quorum that is not the reader's anchor confines nothing.
func TestConfinement_FourKeyInternalControllerUnderPublic(t *testing.T) {
	for _, arm := range []string{"internal", "identifier", "retired", "foreign"} {
		s, arrive := confinementSeat(t)
		a, i, c, b := s.k(0x81), s.k(0x82), s.k(0x83), s.k(0x84)
		q := s.quorumOf(a)
		s.trusts(q)
		ctl := s.put(makeIdentityCert(q, c.id.ContentHash, types.FunctionController, types.ModeInternal))
		s.sign(a.kp, a.id, ctl)
		if !arrive(internalCertPath(ctl), ctl) {
			t.Fatalf("%s: fixture: Q's internal controller cert was refused: %v", arm, s.verifies(ctl))
		}
		idCert := s.put(makeIdentityCert(c.id.ContentHash, i.id.ContentHash, types.FunctionIdentifier, types.ModeInternal))
		s.sign(c.kp, c.id, idCert)
		if !arrive(internalCertPath(idCert), idCert) {
			t.Fatalf("%s: fixture: c's identifier cert was refused: %v", arm, s.verifies(idCert))
		}
		signer := c
		switch arm {
		case "identifier":
			signer = i
		case "retired":
			ret, _ := s.lifecycle(types.KindIdentityRetirement, q, c.id.ContentHash, ctl, nil, a)
			if !arrive(internalCertPath(ret), ret) {
				t.Fatalf("%s: fixture: Q's retirement of c was refused: %v", arm, s.applies(ret, s.load(ret)))
			}
			if !confinedKeys(s.cs, s.li, s.h.selfPeer(), s.att.Index())[c.id.ContentHash] {
				t.Error("a retired internal controller left §9.2's set: an ended controller stays confined (repair set §7.1)")
			}
			continue
		case "foreign":
			// Q′ certifies i — the identity's public-facing identifier key —
			// as its own internal controller. The signer is i.
			qq := s.quorumOf(b)
			hostile := s.put(makeIdentityCert(qq, i.id.ContentHash, types.FunctionController, types.ModeInternal))
			s.sign(b.kp, b.id, hostile)
			s.li.Set(internalCertPath(hostile), hostile)
			signer = i
		}
		agent := s.put(makeIdentityCert(signer.id.ContentHash, s.k(0x85).id.ContentHash, types.FunctionAgent, types.ModePublic))
		s.sign(signer.kp, signer.id, agent)
		// §9.2 is step 4a of the verdict (repair set §7.7): the internal arm
		// fails verification at that step and no other, so the refusal is
		// §9.2's; every control verifies.
		err := s.verifies(agent)
		if arm == "internal" {
			if err == nil || !strings.Contains(err.Error(), "controller_confinement") {
				t.Fatalf("%s: the public agent cert signed by the internal controller should fail step 4a and no other step, got %v", arm, err)
			}
		} else if err != nil {
			t.Fatalf("%s: fixture: the public agent cert does not verify: %v", arm, err)
		}
		kept := arrive(publicCertPath(agent), agent)
		switch arm {
		case "internal":
			if kept {
				t.Error("a public agent cert signed by the four-key internal controller was kept (§9.2)")
			}
		case "identifier", "foreign":
			if !kept {
				t.Errorf("%s: control: a public agent cert signed by the identifier was refused", arm)
			}
		}
	}
}

// §9.2 at a link (repair set §7.7 rule 2, step 4a; ruled on py A-PY-09a-2).
// Four-key: Q certifies controller c at internal/, c certifies identifier i.
// A public agent cert for m signed by c is a confined statement; a local
// create keeps it bound (§6.3), so it can sit in a chain. An internal cert
// below it, attested by m, then reaches the quorum only through it. The
// bottom cert is internal, so step 4a never refuses it on its own: a refusal
// is the link's. Control: the same middle cert signed by the identifier i,
// which is the handle and not confined — the bottom cert verifies.
func TestConfinement_StepFourAAtALink(t *testing.T) {
	for _, arm := range []string{"controller", "identifier"} {
		s, arrive := confinementSeat(t)
		a, i, c, m := s.k(0x91), s.k(0x92), s.k(0x93), s.k(0x94)
		q := s.quorumOf(a)
		s.trusts(q)
		ctl := s.put(makeIdentityCert(q, c.id.ContentHash, types.FunctionController, types.ModeInternal))
		s.sign(a.kp, a.id, ctl)
		if !arrive(internalCertPath(ctl), ctl) {
			t.Fatalf("%s: fixture: Q's internal controller cert was refused: %v", arm, s.verifies(ctl))
		}
		idCert := s.put(makeIdentityCert(c.id.ContentHash, i.id.ContentHash, types.FunctionIdentifier, types.ModeInternal))
		s.sign(c.kp, c.id, idCert)
		if !arrive(internalCertPath(idCert), idCert) {
			t.Fatalf("%s: fixture: c's identifier cert was refused: %v", arm, s.verifies(idCert))
		}
		signer := c
		if arm == "identifier" {
			signer = i
		}
		mid := s.put(makeIdentityCert(signer.id.ContentHash, m.id.ContentHash, types.FunctionAgent, types.ModePublic))
		s.sign(signer.kp, signer.id, mid)
		s.li.Set(publicCertPath(mid), mid) // a local create keeps the binding (§6.3)
		bottom := s.put(makeIdentityCert(m.id.ContentHash, s.k(0x95).id.ContentHash, types.FunctionAgent, types.ModeInternal))
		s.sign(m.kp, m.id, bottom)
		s.li.Set(internalCertPath(bottom), bottom)

		err := s.verifies(bottom)
		switch arm {
		case "controller":
			if err == nil {
				t.Error("a cert whose only road to the quorum runs through a public statement signed by the confined controller verified: §9.2 was not asked of the link (step 4a)")
			} else if err.Error() != "chain_to_quorum_not_found" {
				t.Errorf("the bottom cert failed, but not for want of a road (repair set §7.15 rule 1: a link step 4a refuses is no link): %v", err)
			} else if merr := s.verifies(mid); merr == nil || !strings.Contains(merr.Error(), "controller_confinement") {
				t.Errorf("the link itself → %v, want controller_confinement: the road was lost for another reason", merr)
			}
		case "identifier":
			if err != nil {
				t.Errorf("control: the same chain through a middle cert signed by the identifier does not verify: %v", err)
			}
		}
	}
}
