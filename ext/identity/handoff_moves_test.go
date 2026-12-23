package identity

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Repair set §7.12: a handoff moves the function. The holders of controller
// under a quorum are the heads of its rotation roads, and every reader whose
// subject is "who holds controller under Q now" reads that set: configure's
// phase 2, the arrival and local-create mint, the identity-resolved resolver,
// and the anchor's certified check. Until cut G each looked up Q's own
// statements only, and a handoff's attesting is the old key, so after a
// graceful roll the new key held no cap here while the old key kept its cap,
// stayed the resolved controller and kept anchoring.
//
// The fixture: an agent of Q holding a cap for Q's controller hk (cert C);
// H is hk's handoff of C to k2, dual-signed.

func (c *capSeat) handoff(from, to key, target hash.Hash) (hash.Hash, types.AttestationData) {
	return c.lifecycle(types.KindIdentityRotationHandoff, from.id.ContentHash, to.id.ContentHash, target, nil, from, to)
}

// Row 1: H arrives by sync → k2's cap is admitted and hk's is refused as
// revoked.
func TestHandoffMoves_ASyncedHandoffMovesTheCap(t *testing.T) {
	c := newCapSeat(t, 0x10)
	hk, k2 := c.v.hk, c.k(0x15)
	hh, _ := c.handoff(hk, k2, c.v.cert)
	mergeInOrder(t, c.contactSeat, true, []bind{{publicCertPath(hh), hh}})
	if got, ok := c.li.Get(publicCertPath(hh)); !ok || got != hh {
		t.Fatal("fixture: hk's handoff of C to k2 was refused on arrival")
	}
	if !c.capAuthorizes(k2.id.ContentHash) {
		t.Error("a handoff of the anchor's controller arrived and minted its new key no cap (§7.12 rule 3)")
	}
	if c.capAuthorizes(hk.id.ContentHash) {
		t.Error("a handoff of the anchor's controller arrived and left the rotated-out key's cap authorizing (§7.12 rule 3)")
	}
}

// Row 2: the same H created locally → the same result (§7.13 item 1).
func TestHandoffMoves_ALocallyCreatedHandoffMovesTheCap(t *testing.T) {
	c := newCapSeat(t, 0x20)
	self := c.k(0x20 + 0x0e)
	hk, k2 := c.v.hk, c.k(0x25)
	props, _ := types.EncodeProperties(types.IdentityRotationHandoffProperties{Kind: types.KindIdentityRotationHandoff, TargetCert: c.v.cert})
	a := types.AttestationData{Attesting: hk.id.ContentHash, Attested: k2.id.ContentHash, Properties: props}
	ent, _ := a.ToEntity()
	c.sign(hk.kp, hk.id, ent.ContentHash)
	c.sign(k2.kp, k2.id, ent.ContentHash)
	params, _ := types.IdentityCreateAttestationRequestData{AttestationData: a}.ToEntity()
	callerCap, _ := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{handlerPattern}},
			Operations: types.CapabilityScope{Include: []string{"create_attestation"}},
			Resources:  types.CapabilityScope{Include: []string{"/p/system/identity/*"}},
		}},
		Granter: types.SingleSigGranter(self.id.ContentHash),
		Grantee: self.id.ContentHash,
	}.ToEntity()
	resp, err := c.h.Handle(context.Background(), &handler.Request{Operation: "create_attestation", Params: params,
		Context: &handler.HandlerContext{Store: c.cs, LocationIndex: c.li, LocalPeerID: "p", AuthorHash: self.id.ContentHash,
			CallerCapability: callerCap, HandlerPattern: handlerPattern,
			ServeBound: capability.ServeBound(c.h.Manifest().MaxScope, types.CapabilityTokenData{}).Grants}})
	if err != nil || resp.Status != 200 {
		t.Fatalf("fixture: create_attestation of hk's dual-signed handoff → %v %v", resp, err)
	}
	if !c.capAuthorizes(k2.id.ContentHash) {
		t.Error("a locally created handoff minted its new key no cap (§7.12 rule 3, §7.13 item 1)")
	}
	if c.capAuthorizes(hk.id.ContentHash) {
		t.Error("a locally created handoff left the rotated-out key's cap authorizing")
	}
}

// Row 3: configure after H mints for k2 and not for hk. H is held but never
// processed, so only configure's own phase 2 decides.
func TestHandoffMoves_ConfigureAfterAHandoffMintsTheNewKey(t *testing.T) {
	c := newCapSeat(t, 0x30)
	hk, k2 := c.v.hk, c.k(0x35)
	c.handoff(hk, k2, c.v.cert)
	self := c.k(0x30 + 0x0e)
	res, err := Startup(context.Background(), c.cs, c.li, c.h.selfPeer(), c.att, c.q, self.kp, self.id,
		types.IdentityConfigureRequestData{TrustsQuorum: c.v.q, ControllerGrants: c.grants})
	if err != nil {
		t.Fatal(err)
	}
	minted := map[hash.Hash]bool{}
	for _, h := range res.LocalPeerToControllerCaps {
		for _, k := range []key{hk, k2} {
			if at, ok := c.li.Get(localPeerToControllerCapPath(k.id.ContentHash)); ok && at == h {
				minted[k.id.ContentHash] = true
			}
		}
	}
	if !minted[k2.id.ContentHash] {
		t.Error("configure after a handoff minted the new key no cap (§6.0a phase 2 reads §7.12's holders)")
	}
	if minted[hk.id.ContentHash] || len(res.LocalPeerToControllerCaps) != 1 {
		t.Errorf("configure after a handoff minted %d caps, the rotated-out key's among them=%v; want k2's only",
			len(res.LocalPeerToControllerCaps), minted[hk.id.ContentHash])
	}
}

// Row 4: the identity-resolved resolver after H → k2.
func TestHandoffMoves_TheResolverAnswersTheNewKey(t *testing.T) {
	c := newCapSeat(t, 0x40)
	hk, k2 := c.v.hk, c.k(0x45)
	resolve := makeIdentityResolvedResolver(c.att, c.q, c.h.selfPeer)
	if got, err := resolve(context.Background(), c.v.q, c.cs, c.li, 0); err != nil || got != hk.id.ContentHash {
		t.Fatalf("control: before the handoff the resolver → %v, %v; want hk", got, err)
	}
	c.handoff(hk, k2, c.v.cert)
	if got, err := resolve(context.Background(), c.v.q, c.cs, c.li, 0); err != nil || got != k2.id.ContentHash {
		t.Errorf("after hk's handoff to k2 the resolver → %v, %v; want k2 (§7.12, walk_cert_chain_to_current_controller)", got, err)
	}
}

// Control: a handoff of a contact's controller cert, under another quorum,
// arrives → no cap is minted and none is marked. The contact's identity
// shares hk, so a cascade that ignored the anchor would end this peer's
// grant to hk.
func TestHandoffMoves_AContactsHandoffMovesNothingHere(t *testing.T) {
	c := newCapSeat(t, 0x50)
	hk, x, b := c.v.hk, c.k(0x55), c.k(0x56)
	qq := c.quorumOf(b)
	foreign := c.put(makeIdentityCert(qq, hk.id.ContentHash, types.FunctionController, types.ModePublic))
	c.sign(b.kp, b.id, foreign)
	hh, _ := c.handoff(hk, x, foreign)
	mergeInOrder(t, c.contactSeat, true, []bind{{publicCertPath(foreign), foreign}, {publicCertPath(hh), hh}})
	if _, ok := c.li.Get(localPeerToControllerCapPath(x.id.ContentHash)); ok {
		t.Error("a handoff under another quorum minted its new key this peer's controller cap")
	}
	if !c.capAuthorizes(hk.id.ContentHash) {
		t.Error("a handoff under another quorum ended this peer's grant to hk (§7.11 amended: judged under this peer's anchor)")
	}
}

// Control: a recovery of C after H → k2's cap is refused and the recovery's
// key's cap is admitted. The recovery ends C and every road descending from
// it (§3.6 identity_is_ended, §7.11 rule 2 amended).
func TestHandoffMoves_ARecoveryAfterAHandoffEndsTheNewKey(t *testing.T) {
	c := newCapSeat(t, 0x60)
	hk, k2, n := c.v.hk, c.k(0x65), c.k(0x66)
	hh, _ := c.handoff(hk, k2, c.v.cert)
	mergeInOrder(t, c.contactSeat, true, []bind{{publicCertPath(hh), hh}})
	if !c.capAuthorizes(k2.id.ContentHash) {
		t.Fatal("fixture: the handoff did not move the cap to k2, so its ending measures nothing")
	}
	old := hk.id.ContentHash
	rh, _ := c.lifecycle(types.KindIdentityRotationRecovery, c.v.q, n.id.ContentHash, c.v.cert, &old, c.v.a)
	mergeInOrder(t, c.contactSeat, true, []bind{{publicCertPath(rh), rh}})
	if got, ok := c.li.Get(publicCertPath(rh)); !ok || got != rh {
		t.Fatal("fixture: Q's recovery of C was refused on arrival")
	}
	if c.capAuthorizes(k2.id.ContentHash) {
		t.Error("a recovery of C left the cap of the key C was handed off to authorizing (§7.11 rule 2 amended)")
	}
	if !c.capAuthorizes(n.id.ContentHash) {
		t.Error("a recovery of C after a handoff minted the recovery's key no cap")
	}
}

// Control: hk holds controller by a second live cert under the anchor, and H
// (of C) arrives → hk's cap stands, and k2 is minted.
func TestHandoffMoves_AKeyThatStillHoldsKeepsItsCap(t *testing.T) {
	c := newCapSeat(t, 0x70)
	hk, k2 := c.v.hk, c.k(0x75)
	// Distinct from C by its expires_at: with none it would be C itself.
	second := c.controllerCertUntil(hk, ptr(4_102_444_800_000))
	if second == c.v.cert {
		t.Fatal("fixture: the second cert is C")
	}
	mergeInOrder(t, c.contactSeat, true, []bind{{publicCertPath(second), second}})
	hh, _ := c.handoff(hk, k2, c.v.cert)
	mergeInOrder(t, c.contactSeat, true, []bind{{publicCertPath(hh), hh}})
	if !c.capAuthorizes(hk.id.ContentHash) {
		t.Error("hk still holds controller by a second cert under the anchor, and a handoff of the first marked its cap (§7.11 rule 2 amended)")
	}
	if !c.capAuthorizes(k2.id.ContentHash) {
		t.Error("the handoff minted its new key no cap")
	}
}

// §7.10 amended (G-3): a handoff's cap is bounded by the road, so by the cert
// it rotates. Q's cert for n until T, then n's handoff to k2 with no
// expires_at → k2's cap carries expires_at ≤ T.
func TestHandoffMoves_AHandoffsCapIsBoundedByTheRotatedCert(t *testing.T) {
	c := newCapSeat(t, 0x80)
	n, k2 := c.k(0x85), c.k(0x86)
	const T = uint64(4_102_444_800_000)
	cn := c.controllerCertUntil(n, ptr(T))
	hh, _ := c.handoff(n, k2, cn)
	mergeInOrder(t, c.contactSeat, true, []bind{{publicCertPath(cn), cn}, {publicCertPath(hh), hh}})
	exp, ok := c.capExpiresAt(k2.id.ContentHash)
	if !ok {
		t.Fatal("fixture: the handoff minted k2 no cap")
	}
	if exp == nil || *exp > T {
		t.Errorf("a handoff's cap expires_at = %s, want ≤ %d, the rotated cert's (§7.10 amended: the road)", fmtExp(exp), T)
	}
}

// §7.14 item 1 (§7.12 rule 1 amended) inverted the pin that stood here at cut
// G: a recovery of the HANDOFF ends H, and C still has H as an admissible,
// live next step, so C is a link and the handed-off key is no holder. Rows:
// cut_h_test.go (TestCutH_ARecoveryOfTheHandoffRevivesNothing and controls).

// §7.14 item 2 (ruled; routed as A-G-10c-2): the anchor's certified check
// counts a link.
// After hk's handoff, hk is still a handle Q certified (its signatures verify
// through C, §4.3), so an event naming hk is judged by trusts_quorum alone,
// and an entry seeded by a thief holding hk is not consulted.
func TestHandoffMoves_TheAnchorStillCertifiesAHandedOffKey(t *testing.T) {
	c := newCapSeat(t, 0xa0)
	hk, k2 := c.v.hk, c.k(0xa5)
	c.handoff(hk, k2, c.v.cert)
	ix := c.att.Index()
	if !ownQuorumCertified(c.cs, c.li, c.h.selfPeer(), ix, c.q, c.v.q, k2.id.ContentHash) {
		t.Error("a handoff's new key is not a handle Q certified (§8.4 item 58's handoff half, closed by §7.12)")
	}
	if !ownQuorumCertified(c.cs, c.li, c.h.selfPeer(), ix, c.q, c.v.q, hk.id.ContentHash) {
		t.Error("a handed-off key is no longer a handle Q certified: a thief-seeded entry for it would now refuse Q's own events")
	}
}
