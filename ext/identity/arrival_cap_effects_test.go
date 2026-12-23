package identity

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// IDENTITY §6.3 phase 2 on the ARRIVAL road (G-A2; arch's G-R38-2, repair
// set §8.3: go's build defect against landed text). (identity-retirement, *)
// → revoke_local_caps_for_attested and (identity-cert, controller) →
// maybe_issue_local_controller_cap ran only on the invoked road; a retirement
// that arrived by merge left the retired controller's local peer→controller
// cap authorizing, because dispatch re-checks no liveness.
//
// The cap effects run once per write, at the fixed point, for the statements
// still accepted there (repair set §7.2's "or any side effect"; rust's
// apply_cap_effects after its arrival loop, py's _EFFECTS_CAPS pass).

type capSeat struct {
	*contactSeat
	v      victim
	grants []types.GrantEntry
}

// newCapSeat is an agent of Q (the victim's quorum) configured with
// controller_grants, so it holds a local peer→controller cap for Q's handle
// controller hk. The contacts entry is dropped so the agent's own anchor
// (trusts_quorum) is what item 55 answers to.
func newCapSeat(t *testing.T, seed byte) *capSeat {
	t.Helper()
	s, nli := newHookedContactSeat(t)
	v := s.victim(seed)
	s.li.Remove(contactsQuorumPublishPath(v.hk.id.ContentHash))
	self := s.k(seed + 0x0e)
	// The peer is "p", as the rows that dispatch to it say: peer_config's
	// proof is named in the peer's namespace, and a dispatch context and the
	// handler must agree on who the peer is (binding-admits §22.2).
	s.h.SetupStore(s.cs, s.li, "p")
	s.h.SetupAuthority(self.kp, self.id)
	installOwnGrant(t, s.h)
	grants := []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"*"}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
	}}
	if _, err := Startup(context.Background(), s.cs, s.li, s.h.selfPeer(), s.att, s.q, self.kp, self.id,
		types.IdentityConfigureRequestData{TrustsQuorum: v.q, ControllerGrants: grants}); err != nil {
		t.Fatal(err)
	}
	c := &capSeat{contactSeat: s, v: v, grants: grants}
	if !c.capAuthorizes(v.hk.id.ContentHash) {
		t.Fatal("fixture: configure minted no live cap for Q's controller, so the row measures nothing")
	}
	nli.AddNamedSyncHook("identity/process-attestation", s.h.OnTreeChange)
	return c
}

// capAuthorizes: a cap is bound for grantee and no marker revokes it — what
// dispatch reads (it re-checks no liveness of the controller's cert).
func (c *capSeat) capAuthorizes(grantee hash.Hash) bool {
	h, ok := c.li.Get(localPeerToControllerCapPath(grantee))
	if !ok {
		return false
	}
	ent, ok := c.cs.Get(h)
	if !ok {
		return false
	}
	return !capability.IsRevoked(ent, capability.RevocationContext{ContentStore: c.cs, LocationIndex: c.li})
}

type bind = struct {
	path string
	h    hash.Hash
}

// The defect, driven: Q's own retirement of its controller cert for hk
// arrives by merge. The retirement is accepted (bound) — and hk's local cap
// must no longer authorize.
func TestArrivalCapEffects_ASyncedRetirementRevokesTheRetiredControllersCap(t *testing.T) {
	c := newCapSeat(t, 0xc0)
	hk := c.v.hk.id.ContentHash
	rh, _ := c.lifecycle(types.KindIdentityRetirement, c.v.q, hk, c.v.cert, nil, c.v.a)
	mergeInOrder(t, c.contactSeat, true, []bind{{publicCertPath(rh), rh}})
	if got, ok := c.li.Get(publicCertPath(rh)); !ok || got != rh {
		t.Fatal("fixture: Q's own retirement was refused on arrival, so its effect cannot be observed")
	}
	if c.capAuthorizes(hk) {
		t.Fatal("a retirement accepted by sync left the retired controller's local peer→controller cap authorizing (IDENTITY §6.3 phase 2, revoke_local_caps_for_attested)")
	}
}

// The same, as a one-binding write another peer causes (no write scope: the
// hook judges as the binding lands, which is its own fixed point).
func TestArrivalCapEffects_AnUnscopedRetirementRevokesToo(t *testing.T) {
	c := newCapSeat(t, 0xc8)
	hk := c.v.hk.id.ContentHash
	rh, _ := c.lifecycle(types.KindIdentityRetirement, c.v.q, hk, c.v.cert, nil, c.v.a)
	mergeInOrder(t, c.contactSeat, false, []bind{{publicCertPath(rh), rh}})
	if got, ok := c.li.Get(publicCertPath(rh)); !ok || got != rh {
		t.Fatal("fixture: Q's own retirement was refused on arrival")
	}
	if c.capAuthorizes(hk) {
		t.Fatal("an unscoped arrival of an accepted retirement left the retired controller's cap authorizing")
	}
}

// maybe_issue_local_controller_cap on arrival, where configure's phase 4
// would mint: Q's controller cert for a new key n → n's cap authorizes. A
// foreign quorum's controller cert for m, accepted (it verifies over its own
// quorum), mints this agent nothing.
func TestArrivalCapEffects_AnAcceptedControllerOfThisAgentsQuorumIsMinted(t *testing.T) {
	c := newCapSeat(t, 0xd0)
	n := c.k(0xd5)
	nc := c.put(makeIdentityCert(c.v.q, n.id.ContentHash, types.FunctionController, types.ModePublic))
	c.sign(c.v.a.kp, c.v.a.id, nc)
	b, m := c.k(0xd6), c.k(0xd7)
	qq := c.quorumOf(b)
	mc := c.put(makeIdentityCert(qq, m.id.ContentHash, types.FunctionController, types.ModePublic))
	c.sign(b.kp, b.id, mc)
	mergeInOrder(t, c.contactSeat, true, []bind{{publicCertPath(nc), nc}, {publicCertPath(mc), mc}})
	if got, ok := c.li.Get(publicCertPath(nc)); !ok || got != nc {
		t.Fatal("fixture: Q's controller cert for n was refused on arrival")
	}
	if !c.capAuthorizes(n.id.ContentHash) {
		t.Error("an accepted controller cert of this agent's trusts_quorum arrived by sync and minted no local peer→controller cap (§6.3 maybe_issue_local_controller_cap)")
	}
	if _, ok := c.li.Get(localPeerToControllerCapPath(m.id.ContentHash)); ok {
		t.Error("a foreign quorum's controller cert minted this agent a peer→controller cap (item 55, grant side)")
	}
}

// Both bind orders of one merge carrying Q's retirement of hk's cert and Q's
// controller cert for n: the same caps either way — hk's revoked, n's minted.
func TestMergeOrder_CapEffectsDoNotDependOnBindOrder(t *testing.T) {
	for _, retireFirst := range []bool{false, true} {
		c := newCapSeat(t, 0xe0)
		hk := c.v.hk.id.ContentHash
		rh, _ := c.lifecycle(types.KindIdentityRetirement, c.v.q, hk, c.v.cert, nil, c.v.a)
		n := c.k(0xe5)
		nc := c.put(makeIdentityCert(c.v.q, n.id.ContentHash, types.FunctionController, types.ModePublic))
		c.sign(c.v.a.kp, c.v.a.id, nc)
		order := []bind{{publicCertPath(nc), nc}, {publicCertPath(rh), rh}}
		if retireFirst {
			order = []bind{order[1], order[0]}
		}
		mergeInOrder(t, c.contactSeat, true, order)
		if c.capAuthorizes(hk) {
			t.Errorf("retire first=%v: the retired controller's cap still authorizes", retireFirst)
		}
		if !c.capAuthorizes(n.id.ContentHash) {
			t.Errorf("retire first=%v: the new controller was minted no cap", retireFirst)
		}
	}
}

// A statement accepted on an early pass and refused at the fixed point runs
// no cap effect (repair set §7.2; rust's A-R38-1, py's
// TestACapEffectWaitsForTheFixedPoint). At a contact with no anchor of its
// own, Q′'s entry for k1 makes X — Q′'s retirement of its cert for k1 —
// apply; R — Q's recovery of hk onto k1, signed by k1 — moves the entry for
// k1 to Q's publish (item 54), and X is then refused. In the order X first,
// X is accepted on pass 1. k1's local cap must survive in both orders:
// nothing un-revokes a cap. Mutation, red at X first: run the cap effects on
// first acceptance (in applyArrival).
func TestMergeOrder_ARetirementRefusedAtTheFixedPointRevokesNoCap(t *testing.T) {
	for _, xFirst := range []bool{false, true} {
		s, li := newHookedContactSeat(t)
		v := s.victim(0xf1)
		k1, b := s.k(0xf3), s.k(0xf4)
		qq := s.quorumOf(b)
		k1h := k1.id.ContentHash
		qqCert := s.handleCert(qq, k1h, b)
		qqPub := s.publish(qq, []key{b}, nil, k1h, b, k1)
		if s.h.seedContactsCache(qq) != qqPub {
			t.Fatal("fixture: Q′'s publish did not seed the entry for k1")
		}
		capPath := localPeerToControllerCapPath(k1h)
		capEnt, _ := types.CapabilityTokenData{Granter: types.SingleSigGranter(v.a.id.ContentHash), Grantee: k1h}.ToEntity()
		s.cs.Put(capEnt)
		s.li.Set(capPath, capEnt.ContentHash)

		old := v.hk.id.ContentHash
		rh, ra := s.lifecycle(types.KindIdentityRotationRecovery, v.q, k1h, v.cert, &old, v.a, k1)
		xh, xa := s.lifecycle(types.KindIdentityRetirement, qq, k1h, qqCert, nil, b)
		if err := s.applies(xh, xa); err != nil {
			t.Fatalf("fixture: before the merge Q′'s retirement does not apply, so no pass accepts it: %v", err)
		}
		if err := s.applies(rh, ra); err != nil {
			t.Fatalf("fixture: Q's recovery does not apply: %v", err)
		}

		li.AddNamedSyncHook("identity/process-attestation", s.h.OnTreeChange)
		rB, xB := bind{publicCertPath(rh), rh}, bind{publicCertPath(xh), xh}
		order := []bind{rB, xB}
		if xFirst {
			order = []bind{xB, rB}
		}
		mergeInOrder(t, s, true, order)

		if s.cached(k1h) != v.pub {
			t.Fatalf("X first=%v: R did not move the entry for k1, so X's verdict never changed and the row measures nothing", xFirst)
		}
		if _, ok := li.Get(publicCertPath(xh)); ok {
			t.Fatalf("X first=%v: Q′'s retirement stayed bound after the entry for k1 moved to Q's publish", xFirst)
		}
		ent, _ := s.cs.Get(capEnt.ContentHash)
		if got, ok := li.Get(capPath); !ok || got != capEnt.ContentHash ||
			capability.IsRevoked(ent, capability.RevocationContext{ContentStore: s.cs, LocationIndex: li}) {
			t.Errorf("X first=%v: k1's local cap was revoked by a retirement this reader refuses at the fixed point", xFirst)
		}
	}
}

// A re-sync of the same write changes nothing: hk's cap stays revoked (one
// marker, the first), n's cap is the same cap, still live.
func TestArrivalCapEffects_ReSyncIsIdempotent(t *testing.T) {
	c := newCapSeat(t, 0xa0)
	hk := c.v.hk.id.ContentHash
	hkCap, _ := c.li.Get(localPeerToControllerCapPath(hk))
	rh, _ := c.lifecycle(types.KindIdentityRetirement, c.v.q, hk, c.v.cert, nil, c.v.a)
	n := c.k(0xa5)
	nc := c.put(makeIdentityCert(c.v.q, n.id.ContentHash, types.FunctionController, types.ModePublic))
	c.sign(c.v.a.kp, c.v.a.id, nc)
	write := []bind{{publicCertPath(nc), nc}, {publicCertPath(rh), rh}}
	mergeInOrder(t, c.contactSeat, true, write)
	marker, ok := c.li.Get(capability.RevocationPathFor(hkCap))
	if !ok {
		t.Fatal("fixture: the first sync wrote no marker for hk's cap")
	}
	nCap, _ := c.li.Get(localPeerToControllerCapPath(n.id.ContentHash))
	// Twice as the same binding, then twice as a fresh one (unbound first),
	// so the hook fires on the re-sync whether or not a same-hash rebind does.
	for i := 0; i < 4; i++ {
		if i >= 2 {
			c.li.Remove(publicCertPath(nc))
			c.li.Remove(publicCertPath(rh))
		}
		mergeInOrder(t, c.contactSeat, true, write)
	}
	if got, _ := c.li.Get(capability.RevocationPathFor(hkCap)); got != marker {
		t.Error("a re-sync rewrote the revocation marker for hk's cap")
	}
	if _, ok := c.li.Get(localPeerToControllerCapPath(hk)); ok {
		t.Error("a re-sync re-bound the retired controller's cap")
	}
	if got, _ := c.li.Get(localPeerToControllerCapPath(n.id.ContentHash)); got != nCap || !c.capAuthorizes(n.id.ContentHash) {
		t.Error("a re-sync changed or revoked the new controller's cap")
	}
}
