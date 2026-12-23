package identity

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Cut H: IDENTITY repair set §7.14, cut G's five readings ruled. Each row is
// a check-set line of §7.12 (amended) or §7.14.
//
// The fixture is capSeat's: an agent of Q holding a cap for Q's controller hk
// (cert C); H is hk's handoff of C to k2.

// configureMints runs configure again, as the agent itself, and returns the
// keys it minted a controller cap for.
func (c *capSeat) configureMints(seed byte) map[hash.Hash]bool {
	c.t.Helper()
	self := c.k(seed + 0x0e)
	res, err := Startup(context.Background(), c.cs, c.li, c.h.selfPeer(), c.att, c.q, self.kp, self.id,
		types.IdentityConfigureRequestData{TrustsQuorum: c.v.q, ControllerGrants: c.grants})
	if err != nil {
		c.t.Fatal(err)
	}
	minted := map[hash.Hash]bool{}
	for _, h := range res.LocalPeerToControllerCaps {
		ent, ok := c.cs.Get(h)
		if !ok {
			c.t.Fatalf("configure returned cap %s, which the store does not hold", h)
		}
		d, err := types.CapabilityTokenDataFromEntity(ent)
		if err != nil {
			c.t.Fatal(err)
		}
		minted[d.Grantee] = true
	}
	return minted
}

// movedTo merges H (hk → k2) and checks the cap moved, so a later ending
// measures something.
func (c *capSeat) movedTo(k2 key) hash.Hash {
	c.t.Helper()
	hh, _ := c.handoff(c.v.hk, k2, c.v.cert)
	mergeInOrder(c.t, c.contactSeat, true, []bind{{publicCertPath(hh), hh}})
	if !c.capAuthorizes(k2.id.ContentHash) || c.capAuthorizes(c.v.hk.id.ContentHash) {
		c.t.Fatal("fixture: the handoff did not move the cap from hk to k2")
	}
	return hh
}

// H-1 (§7.12 amended): C for hk, H (hk → k2), then Q's recovery of H to k3 →
// k3's cap is admitted, k2's is refused, configure mints for k3 alone, and
// the resolver answers k3. Inverts cut G's
// TestHandoffMoves_ARecoveryOfTheHandoffRevivesTheHandedOffKey.
func TestCutH_ARecoveryOfTheHandoffRevivesNothing(t *testing.T) {
	c := newCapSeat(t, 0x10)
	hk, k2, k3 := c.v.hk, c.k(0x15), c.k(0x16)
	hh := c.movedTo(k2)
	old := k2.id.ContentHash
	rh, _ := c.lifecycle(types.KindIdentityRotationRecovery, c.v.q, k3.id.ContentHash, hh, &old, c.v.a)
	mergeInOrder(t, c.contactSeat, true, []bind{{publicCertPath(rh), rh}})
	if got, ok := c.li.Get(publicCertPath(rh)); !ok || got != rh {
		t.Fatal("fixture: Q's recovery of the handoff was refused on arrival")
	}
	live := enumerateLiveControllerCerts(c.cs, c.li, c.h.selfPeer(), c.att.Index(), c.q, c.v.q)
	if _, ok := live.head(c.v.cert); ok || live.holds(hk.id.ContentHash) {
		t.Error("a recovery of hk's handoff made C a holder again: the handed-off key holds controller beside the recovery's key (§7.14 item 1)")
	}
	if !c.capAuthorizes(k3.id.ContentHash) {
		t.Error("Q's recovery of the handoff minted its key no cap")
	}
	if c.capAuthorizes(k2.id.ContentHash) {
		t.Error("Q's recovery of the handoff left the handoff's key's cap authorizing")
	}
	if c.capAuthorizes(hk.id.ContentHash) {
		t.Error("the handed-off key's cap authorizes after a recovery of its handoff")
	}
	if m := c.configureMints(0x10); !m[k3.id.ContentHash] || len(m) != 1 {
		t.Errorf("configure after a recovery of the handoff minted %v; want k3's cap alone", m)
	}
	resolve := makeIdentityResolvedResolver(c.att, c.q, c.h.selfPeer)
	if got, err := resolve(context.Background(), c.v.q, c.cs, c.li, 0); err != nil || got != k3.id.ContentHash {
		t.Errorf("the resolver after a recovery of the handoff → %v, %v; want k3", got, err)
	}
}

// H-1 control: a retirement of H in its place → configure mints for no key
// on that road.
func TestCutH_ARetirementOfTheHandoffEndsTheRoad(t *testing.T) {
	c := newCapSeat(t, 0x20)
	hk, k2 := c.v.hk, c.k(0x25)
	hh := c.movedTo(k2)
	rh, _ := c.lifecycle(types.KindIdentityRetirement, c.v.q, k2.id.ContentHash, hh, nil, c.v.a)
	mergeInOrder(t, c.contactSeat, true, []bind{{publicCertPath(rh), rh}})
	if got, ok := c.li.Get(publicCertPath(rh)); !ok || got != rh {
		t.Fatal("fixture: Q's retirement of the handoff was refused on arrival")
	}
	if m := c.configureMints(0x20); m[hk.id.ContentHash] || m[k2.id.ContentHash] {
		t.Errorf("configure after a retirement of the handoff minted %v; want no key on that road (§7.14 item 1)", m)
	}
	if c.capAuthorizes(hk.id.ContentHash) || c.capAuthorizes(k2.id.ContentHash) {
		t.Error("a key on a retired road holds an authorizing cap")
	}
}

// H-1 control, through H-3: hk's revocation of H in its place → C is the head
// again: k2's cap is refused, and configure mints for hk. A revoked handoff is
// not live, so the road reads as though it was never made.
func TestCutH_ARevocationOfTheHandoffRestoresTheRotatedCert(t *testing.T) {
	c := newCapSeat(t, 0x30)
	hk, k2 := c.v.hk, c.k(0x35)
	hh := c.movedTo(k2)
	rev := c.put(revocationOf(hk.id.ContentHash, hh))
	c.sign(hk.kp, hk.id, rev)
	mergeInOrder(t, c.contactSeat, true, []bind{{publicCertPath(rev), rev}})
	live := enumerateLiveControllerCerts(c.cs, c.li, c.h.selfPeer(), c.att.Index(), c.q, c.v.q)
	if _, ok := live.head(c.v.cert); !ok {
		t.Fatal("hk's revocation of its own handoff did not make C the head again")
	}
	if c.capAuthorizes(k2.id.ContentHash) {
		t.Error("a synced revocation of the handoff left k2's cap authorizing (§7.14 item 3)")
	}
	if m := c.configureMints(0x30); !m[hk.id.ContentHash] || m[k2.id.ContentHash] {
		t.Errorf("configure after a revocation of the handoff minted %v; want hk's cap and not k2's", m)
	}
	if !c.capAuthorizes(hk.id.ContentHash) {
		t.Error("configure's cap for hk does not authorize")
	}
}

// H-2 (§7.14 item 2): at an agent of Q, Q's recovery R of C to k3, then Q's
// recovery of R (old_handle k3) to k4, with a contacts entry for k3 seeded by
// another quorum present → the second recovery is applied, and k4's cap is
// admitted. Q's recoveries are roots of the certified check, so the entry is
// never consulted for k3. go built this at cut G; py is the seat that moves.
func TestCutH_QRecoversItsRecoveredControllerAgain(t *testing.T) {
	c := newCapSeat(t, 0x40)
	hk, k3, k4, b := c.v.hk, c.k(0x45), c.k(0x46), c.k(0x47)
	old := hk.id.ContentHash
	r1, _ := c.lifecycle(types.KindIdentityRotationRecovery, c.v.q, k3.id.ContentHash, c.v.cert, &old, c.v.a)
	mergeInOrder(t, c.contactSeat, true, []bind{{publicCertPath(r1), r1}})
	if !c.capAuthorizes(k3.id.ContentHash) {
		t.Fatal("fixture: Q's first recovery minted k3 no cap")
	}
	qq := c.quorumOf(b)
	foreign := c.publish(qq, []key{b}, nil, k3.id.ContentHash, b, k3)
	c.h.seedContactsCache(qq)
	if c.cached(k3.id.ContentHash) != foreign {
		t.Fatal("fixture: the foreign publish signed by k3 did not seed the entry for k3")
	}
	if !ownQuorumCertified(c.cs, c.li, c.h.selfPeer(), c.att.Index(), c.q, c.v.q, k3.id.ContentHash) {
		t.Error("Q's recovered key k3 is not a handle Q certified: Q's recoveries are not roots of the certified check")
	}
	old3 := k3.id.ContentHash
	r2, _ := c.lifecycle(types.KindIdentityRotationRecovery, c.v.q, k4.id.ContentHash, r1, &old3, c.v.a)
	mergeInOrder(t, c.contactSeat, true, []bind{{publicCertPath(r2), r2}})
	if got, ok := c.li.Get(publicCertPath(r2)); !ok || got != r2 {
		t.Fatal("Q's second recovery was refused: the entry another quorum seeded for k3 judged Q's own controller here")
	}
	if !c.capAuthorizes(k4.id.ContentHash) {
		t.Error("Q's second recovery minted k4 no cap")
	}
	if c.capAuthorizes(k3.id.ContentHash) {
		t.Error("Q's second recovery left k3's cap authorizing")
	}
}

// H-3 (§7.14 item 3): Q's revocation of C arrives by sync → hk's cap is
// refused. Until cut H only revoke_attestation cascaded.
func TestCutH_ASyncedRevocationEndsTheControllerCap(t *testing.T) {
	c := newCapSeat(t, 0x50)
	rev := c.put(revocationOf(c.v.q, c.v.cert))
	c.sign(c.v.a.kp, c.v.a.id, rev)
	mergeInOrder(t, c.contactSeat, true, []bind{{publicCertPath(rev), rev}})
	if c.capAuthorizes(c.v.hk.id.ContentHash) {
		t.Error("Q's revocation of C arrived by sync and left hk's cap authorizing (§7.14 item 3)")
	}
}

// H-3 control: after H, the same revocation → k2's cap is refused too.
func TestCutH_ASyncedRevocationEndsTheRoadsHandoffs(t *testing.T) {
	c := newCapSeat(t, 0x60)
	k2 := c.k(0x65)
	c.movedTo(k2)
	rev := c.put(revocationOf(c.v.q, c.v.cert))
	c.sign(c.v.a.kp, c.v.a.id, rev)
	mergeInOrder(t, c.contactSeat, true, []bind{{publicCertPath(rev), rev}})
	if c.capAuthorizes(k2.id.ContentHash) {
		t.Error("Q's revocation of C arrived after H and left k2's cap authorizing (§7.14 item 3: every handoff descending from it)")
	}
}

// H-3 control: a revocation of C that does not verify arrives → hk's cap is
// admitted. Then the outcome rule, go's own row: once that revocation counts
// — here its signature lands — the next write's fixed point ends the cap,
// though the revocation itself does not arrive again.
func TestCutH_AnUnverifiableRevocationEndsNothingUntilItCounts(t *testing.T) {
	c := newCapSeat(t, 0x70)
	stranger := c.k(0x75)
	rev := c.put(revocationOf(c.v.q, c.v.cert))
	c.sign(stranger.kp, stranger.id, rev)
	mergeInOrder(t, c.contactSeat, true, []bind{{publicCertPath(rev), rev}})
	if got, ok := c.li.Get(publicCertPath(rev)); !ok || got != rev {
		t.Fatal("fixture: the unverifiable revocation was unbound (§7.4: phase 2a never unbinds one)")
	}
	if !c.capAuthorizes(c.v.hk.id.ContentHash) {
		t.Fatal("a revocation of C that does not verify ended hk's cap: an unverifiable statement ended a capability")
	}
	c.sign(c.v.a.kp, c.v.a.id, rev)
	b := c.k(0x76)
	other := c.put(makeIdentityCert(c.quorumOf(b), c.k(0x77).id.ContentHash, types.FunctionController, types.ModePublic))
	c.sign(b.kp, b.id, other)
	mergeInOrder(t, c.contactSeat, true, []bind{{publicCertPath(other), other}})
	if c.capAuthorizes(c.v.hk.id.ContentHash) {
		t.Error("Q's revocation of C counts now, and the next write's fixed point left hk's cap authorizing (§7.14 item 3: the obligation is on the outcome)")
	}
}

// H-4 (§7.14 item 5): after H, an agent cert signed by k2 → recognized.
// Control: before any handoff, hk's agent cert → recognized.
func TestCutH_ROLERecognizesTheHandedOffKeysAgents(t *testing.T) {
	c := newCapSeat(t, 0x80)
	hk, k2 := c.v.hk, c.k(0x85)
	agentOf := func(signer key, peer byte) (hash.Hash, types.AttestationData) {
		a := makeIdentityCert(signer.id.ContentHash, c.k(peer).id.ContentHash, types.FunctionAgent, types.ModePublic)
		h := c.put(a)
		c.sign(signer.kp, signer.id, h)
		return h, a
	}
	if h, a := agentOf(hk, 0x86); !recognizes(c, h, a) {
		t.Fatal("control: an agent cert signed by Q's controller hk is not recognized")
	}
	c.movedTo(k2)
	if h, a := agentOf(k2, 0x87); !recognizes(c, h, a) {
		t.Error("after H an agent cert signed by k2 is not recognized: ROLE does not read identity_verify_cert (§7.14 item 5)")
	}
}

// H-4 control: an agent cert whose chain ends at a quorum the reader neither
// trusts nor holds an entry for → not recognized. With an entry for that
// identity's handle → recognized (the contacts half of the rule).
func TestCutH_ROLERecognizesOnlyATrustedOrEnteredQuorum(t *testing.T) {
	c := newCapSeat(t, 0x90)
	b, x := c.k(0x95), c.k(0x96)
	qq := c.quorumOf(b)
	ctl := c.put(makeIdentityCert(qq, x.id.ContentHash, types.FunctionController, types.ModePublic))
	c.sign(b.kp, b.id, ctl)
	agent := makeIdentityCert(x.id.ContentHash, c.k(0x97).id.ContentHash, types.FunctionAgent, types.ModePublic)
	ah := c.put(agent)
	c.sign(x.kp, x.id, ah)
	ix := c.att.Index()
	if IdentityVerifyCert(c.cs, c.li, c.h.selfPeer(), ix, c.q, ah, agent) != nil {
		t.Fatal("fixture: the foreign identity's agent cert does not verify, so the row measures the verifier, not the quorum link")
	}
	if recognizes(c, ah, agent) {
		t.Error("an agent cert whose chain ends at a quorum neither trusted nor entered was recognized")
	}
	c.publish(qq, []key{b}, nil, x.id.ContentHash, b, x)
	c.h.seedContactsCache(qq)
	if !recognizes(c, ah, agent) {
		t.Error("an agent cert whose chain ends at the quorum of the reader's contacts entry for the identity was not recognized")
	}
}

// recognizes is ROLE §4.7 at this agent, through identity.
func recognizes(c *capSeat, h hash.Hash, a types.AttestationData) bool {
	_, ok := IdentityRecognizesAgentCert(c.cs, c.li, c.h.selfPeer(), c.att.Index(), c.q, h, a)
	return ok
}

// H-4, the shape the wire row found: Q's controller hk is also certified as
// controller by four other quorums. An agent cert signed by hk is recognized:
// some verifying chain ends at trusts_quorum. The verifier's walk returns the
// first chain that reaches any quorum, so recognition that asked only where
// that one chain ended refused hk's agents whenever another quorum's cert was
// tried first (go's pass 7b at 7d2639c, role_stage2_recognize_on_attest_*).
func TestCutH_ROLERecognizesAKeyCertifiedUnderSeveralQuorums(t *testing.T) {
	c := newCapSeat(t, 0xb0)
	hk := c.v.hk
	for i := byte(0); i < 4; i++ {
		b := c.k(0xb5 + i)
		other := c.put(makeIdentityCert(c.quorumOf(b), hk.id.ContentHash, types.FunctionController, types.ModePublic))
		c.sign(b.kp, b.id, other)
	}
	a := makeIdentityCert(hk.id.ContentHash, c.k(0xbe).id.ContentHash, types.FunctionAgent, types.ModePublic)
	h := c.put(a)
	c.sign(hk.kp, hk.id, h)
	if !recognizes(c, h, a) {
		t.Error("an agent cert signed by Q's controller, which four other quorums also certify, was not recognized: recognition read where the verifier's first chain ended, not whether a chain ends at trusts_quorum")
	}
}
