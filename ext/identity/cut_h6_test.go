package identity

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Cut H-6: IDENTITY repair set §7.15 rules 1 and 2. A walk counts a statement
// only where identity_verify_link passes for it, and no verdict depends on
// which chain is tried first. Each row is a line of §7.15's "What a check set
// must drive". The fixture is capSeat's, as in cut_h_test.go.

// ① Q's revocation of H arrives by sync → k2's cap is refused, configure
// mints for hk and not k2, and the resolver answers hk. Until H-6 the walk
// read admissible and live, never step 3, so the anchor's own revocation of
// the handoff left k2 holding controller.
func TestCutH6_TheAnchorsRevocationOfTheHandoffEndsTheNewKeysHold(t *testing.T) {
	c := newCapSeat(t, 0x70)
	hk, k2 := c.v.hk, c.k(0x75)
	hh := c.movedTo(k2)
	rev := c.put(revocationOf(c.v.q, hh))
	c.sign(c.v.a.kp, c.v.a.id, rev)
	mergeInOrder(t, c.contactSeat, true, []bind{{publicCertPath(rev), rev}})
	if err := c.verifies(hh); err == nil {
		t.Fatal("fixture: Q's revocation of H does not count against H at step 3")
	}
	live := enumerateLiveControllerCerts(c.cs, c.li, c.h.selfPeer(), c.att.Index(), c.q, c.v.q)
	if live.holds(k2.id.ContentHash) {
		t.Error("k2 holds controller after the anchor revoked its handoff: the walk counted a statement the verifier refuses (§7.15 rule 2)")
	}
	if _, ok := live.head(c.v.cert); !ok {
		t.Error("C is not the head again after the anchor revoked its handoff (§7.15 rule 2)")
	}
	if c.capAuthorizes(k2.id.ContentHash) {
		t.Error("Q's revocation of H arrived by sync and left k2's cap authorizing")
	}
	if m := c.configureMints(0x70); !m[hk.id.ContentHash] || m[k2.id.ContentHash] {
		t.Errorf("configure after Q's revocation of H minted %v; want hk's cap and not k2's", m)
	}
	resolve := makeIdentityResolvedResolver(c.att, c.q, c.h.selfPeer)
	if got, err := resolve(context.Background(), c.v.q, c.cs, c.li, 0); err != nil || got != hk.id.ContentHash {
		t.Errorf("the resolver after Q's revocation of H → %v, %v; want hk", got, err)
	}
}

// ① control: k2 revokes H. k2 is neither H's issuer (hk) nor the anchor, so
// the revocation is bound and counts toward nothing: k2 still holds.
func TestCutH6_ARevocationOfTheHandoffByItsNewKeyCountsForNothing(t *testing.T) {
	c := newCapSeat(t, 0x78)
	k2 := c.k(0x7d)
	hh := c.movedTo(k2)
	rev := c.put(revocationOf(k2.id.ContentHash, hh))
	c.sign(k2.kp, k2.id, rev)
	mergeInOrder(t, c.contactSeat, true, []bind{{publicCertPath(rev), rev}})
	if !enumerateLiveControllerCerts(c.cs, c.li, c.h.selfPeer(), c.att.Index(), c.q, c.v.q).holds(k2.id.ContentHash) {
		t.Error("k2's own revocation of H ended k2's hold: a revocation by neither the issuer nor the anchor counted")
	}
	if !c.capAuthorizes(k2.id.ContentHash) {
		t.Error("k2's own revocation of H ended k2's cap")
	}
}

// ② Step 4a on a road: Q certifies m as an internal controller and m
// certifies s as a sub-controller, so s is in §9.2's set and is no root
// under Q. A public handoff of C to s is refused by the verifier at step 4a
// → s holds nothing, and hk still holds. Until H-6 the walk asked no step
// 4a, so the handoff moved the function to a confined key.
func TestCutH6_AHandoffToAConfinedKeyMovesNothing(t *testing.T) {
	c := newCapSeat(t, 0x80)
	hk, m, s := c.v.hk, c.k(0x84), c.k(0x85)
	ctl := c.put(makeIdentityCert(c.v.q, m.id.ContentHash, types.FunctionController, types.ModeInternal))
	c.sign(c.v.a.kp, c.v.a.id, ctl)
	sub := c.put(makeIdentityCert(m.id.ContentHash, s.id.ContentHash, types.FunctionController, types.ModeInternal))
	c.sign(m.kp, m.id, sub)
	mergeInOrder(t, c.contactSeat, true, []bind{{internalCertPath(ctl), ctl}, {internalCertPath(sub), sub}})
	if !confinedKeys(c.cs, c.li, c.h.selfPeer(), c.att.Index())[s.id.ContentHash] {
		t.Fatal("fixture: m's sub-controller cert did not put s in §9.2's set")
	}
	hh, _ := c.handoff(hk, s, c.v.cert)
	if err := c.verifies(hh); err == nil {
		t.Fatal("fixture: the public handoff of C to a confined key verifies")
	}
	live := enumerateLiveControllerCerts(c.cs, c.li, c.h.selfPeer(), c.att.Index(), c.q, c.v.q)
	if live.holds(s.id.ContentHash) {
		t.Error("a handoff refused at step 4a moved controller to the confined key (§7.15 rule 2)")
	}
	if !live.holds(hk.id.ContentHash) {
		t.Error("hk stopped holding through a handoff the verifier refuses")
	}
	if minted := c.configureMints(0x80); !minted[hk.id.ContentHash] || minted[s.id.ContentHash] {
		t.Errorf("configure after a refused handoff minted %v; want hk's cap and not s's", minted)
	}
}

// ③ Order: agent cert A by s, which has two authorizing certs — X from hk
// and Y from k1, each certified by Q — and the anchor has revoked one of
// them. A verifies. Run twice, X and Y swapping roles, so the revoked road
// sorts first in one of the runs. Until H-6 the walk returned the first
// chain and then checked its links, so A was refused in exactly one order.
// Control: both revoked → A is refused.
func TestCutH6_ACertWithAGoodRoadVerifiesWhicheverRoadIsTriedFirst(t *testing.T) {
	for _, revoke := range []string{"X", "Y", "both"} {
		c := newCapSeat(t, 0x90)
		hk, k1, s := c.v.hk, c.k(0x95), c.k(0x96)
		c1 := c.put(makeIdentityCert(c.v.q, k1.id.ContentHash, types.FunctionController, types.ModePublic))
		c.sign(c.v.a.kp, c.v.a.id, c1)
		x := c.put(makeIdentityCert(hk.id.ContentHash, s.id.ContentHash, types.FunctionController, types.ModeInternal))
		c.sign(hk.kp, hk.id, x)
		y := c.put(makeIdentityCert(k1.id.ContentHash, s.id.ContentHash, types.FunctionController, types.ModeInternal))
		c.sign(k1.kp, k1.id, y)
		a := c.put(makeIdentityCert(s.id.ContentHash, c.k(0x97).id.ContentHash, types.FunctionAgent, types.ModeInternal))
		c.sign(s.kp, s.id, a)
		if err := c.verifies(a); err != nil {
			t.Fatalf("%s: fixture: A with two good roads does not verify: %v", revoke, err)
		}
		var targets []hash.Hash
		switch revoke {
		case "X":
			targets = []hash.Hash{x}
		case "Y":
			targets = []hash.Hash{y}
		default:
			targets = []hash.Hash{x, y}
		}
		for _, target := range targets {
			rev := c.put(revocationOf(c.v.q, target))
			c.sign(c.v.a.kp, c.v.a.id, rev)
			if c.verifies(target) == nil {
				t.Fatalf("%s: fixture: the anchor's revocation does not count against %s", revoke, target)
			}
		}
		err := c.verifies(a)
		switch {
		case revoke == "both" && err == nil:
			t.Error("control: A verifies with both of its roads revoked")
		case revoke != "both" && err != nil:
			first := "X"
			if hashLess(y, x) {
				first = "Y"
			}
			t.Errorf("A has a good road but is refused with %s revoked (%s sorts first): %v — the verdict depends on which chain is tried first (§7.15 rule 1)", revoke, first, err)
		}
	}
}
