package identity

import (
	"context"
	"fmt"
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// IDENTITY repair set §7.10 and §7.11 rule 2 (cut F, F-1 and F-3), in
// process: a controller cap's lifetime is its controller's. It ends no later
// than the cert it was issued for, and a recovery that supersedes the key
// ends it. The wire rows are identity_r80_* in cmd/internal/validate.

// capExpiresAt is the expires_at of the cap bound at grantee's slot; ok is
// false when none is bound.
func (c *capSeat) capExpiresAt(grantee hash.Hash) (exp *uint64, ok bool) {
	c.t.Helper()
	h, bound := c.li.Get(localPeerToControllerCapPath(grantee))
	if !bound {
		return nil, false
	}
	ent, held := c.cs.Get(h)
	if !held {
		c.t.Fatal("the slot's cap is not held")
	}
	d, err := types.CapabilityTokenDataFromEntity(ent)
	if err != nil {
		c.t.Fatal(err)
	}
	return d.ExpiresAt, true
}

// controllerCertUntil puts Q's controller cert for n with expires_at exp,
// signed by Q's signer, and returns its hash.
func (c *capSeat) controllerCertUntil(n key, exp *uint64) hash.Hash {
	a := makeIdentityCert(c.v.q, n.id.ContentHash, types.FunctionController, types.ModePublic)
	a.ExpiresAt = exp
	h := c.put(a)
	c.sign(c.v.a.kp, c.v.a.id, h)
	return h
}

func ptr(v uint64) *uint64 { return &v }

func fmtExp(e *uint64) string {
	if e == nil {
		return "none"
	}
	return fmt.Sprint(*e)
}

// §7.10 on the arrival road: Q's controller cert for n, expiring at T,
// arrives → n's cap carries expires_at T. Until cut F it carried the
// record's bound only (none, for the peer's own configure), so the cap
// outlived the identity's own statement of when n's authority ends.
func TestCapLifetime_AnArrivedCertsExpiryBoundsItsCap(t *testing.T) {
	c := newCapSeat(t, 0x30)
	n := c.k(0x35)
	T := nowMillis() + 3_600_000
	nc := c.controllerCertUntil(n, ptr(T))
	mergeInOrder(t, c.contactSeat, true, []bind{{publicCertPath(nc), nc}})
	exp, ok := c.capExpiresAt(n.id.ContentHash)
	if !ok {
		t.Fatal("fixture: Q's controller cert for n arrived and minted no cap")
	}
	if exp == nil || *exp != T {
		t.Fatalf("n's cap expires_at = %v, want the cert's %d (repair set §7.10)", exp, T)
	}
}

// §7.10's renewal control: a second cert for n expiring later arrives →
// the cap minted for it carries the later expiry, the latest of n's live
// certs. The bound locks nobody out.
func TestCapLifetime_ARenewalIssuesACapToTheLaterExpiry(t *testing.T) {
	c := newCapSeat(t, 0x40)
	n := c.k(0x45)
	T := nowMillis() + 3_600_000
	nc := c.controllerCertUntil(n, ptr(T))
	mergeInOrder(t, c.contactSeat, true, []bind{{publicCertPath(nc), nc}})
	nc2 := c.controllerCertUntil(n, ptr(T+3_600_000))
	mergeInOrder(t, c.contactSeat, true, []bind{{publicCertPath(nc2), nc2}})
	exp, ok := c.capExpiresAt(n.id.ContentHash)
	if !ok || exp == nil || *exp != T+3_600_000 {
		t.Fatalf("after a renewal n's cap expires_at = %v, want the renewal's %d", exp, T+3_600_000)
	}
}

// §7.10 on the configure road, with phase 4's de-duplication: n holds two
// live certs, one expiring at T and one with no expiry → the one cap is not
// bounded by the cert (a cert with none imposes none); with both bounded,
// the latest bounds it.
func TestCapLifetime_ConfigureTakesTheLatestOfAControllersCerts(t *testing.T) {
	for _, tc := range []struct {
		name   string
		second *uint64
		want   func(T uint64) *uint64
	}{
		{"one cert has no expiry", nil, func(uint64) *uint64 { return nil }},
		{"both expire", ptr(1), func(T uint64) *uint64 { return ptr(T + 7_200_000) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCapSeat(t, 0x50)
			n := c.k(0x55)
			T := nowMillis() + 3_600_000
			for _, h := range []hash.Hash{c.controllerCertUntil(n, ptr(T)), c.controllerCertUntil(n, func() *uint64 {
				if tc.second == nil {
					return nil
				}
				return ptr(T + 7_200_000)
			}())} {
				c.li.Set(publicCertPath(h), h)
			}
			if _, err := Startup(context.Background(), c.cs, c.li, c.h.selfPeer(), c.att, c.q, c.k(0x50+0x0e).kp, c.k(0x50+0x0e).id,
				types.IdentityConfigureRequestData{TrustsQuorum: c.v.q, ControllerGrants: c.grants}); err != nil {
				t.Fatal(err)
			}
			exp, ok := c.capExpiresAt(n.id.ContentHash)
			if !ok {
				t.Fatal("configure minted n no cap")
			}
			want := tc.want(T)
			if (exp == nil) != (want == nil) || (exp != nil && *exp != *want) {
				t.Fatalf("n's cap expires_at = %s, want %s", fmtExp(exp), fmtExp(want))
			}
		})
	}
}

// §7.11 rule 2: Q's recovery of hk's controller cert to a new key n arrives
// → hk's cap is refused and n's is admitted. Until cut F the recovery only
// minted for n, so the key the recovery names compromised kept its cap.
func TestCapLifetime_ARecoveryEndsTheSupersededKeysCap(t *testing.T) {
	c := newCapSeat(t, 0x60)
	hk := c.v.hk.id.ContentHash
	n := c.k(0x65)
	rh, _ := c.lifecycle(types.KindIdentityRotationRecovery, c.v.q, n.id.ContentHash, c.v.cert, &hk, c.v.a)
	mergeInOrder(t, c.contactSeat, true, []bind{{publicCertPath(rh), rh}})
	if got, ok := c.li.Get(publicCertPath(rh)); !ok || got != rh {
		t.Fatal("fixture: Q's recovery of hk was refused on arrival")
	}
	if c.capAuthorizes(hk) {
		t.Error("an accepted recovery of hk left the superseded key's cap authorizing (repair set §7.11 rule 2)")
	}
	if !c.capAuthorizes(n.id.ContentHash) {
		t.Error("an accepted recovery minted the recovered key no cap (§7.11 rule 1)")
	}
}

// Control: another quorum's recovery naming hk ends nothing here — this
// peer's caps answer to its own anchor.
func TestCapLifetime_AForeignRecoveryEndsNoCap(t *testing.T) {
	c := newCapSeat(t, 0x70)
	hk := c.v.hk.id.ContentHash
	b, n := c.k(0x75), c.k(0x76)
	qq := c.quorumOf(b)
	rh, _ := c.lifecycle(types.KindIdentityRotationRecovery, qq, n.id.ContentHash, c.v.cert, &hk, b)
	mergeInOrder(t, c.contactSeat, true, []bind{{publicCertPath(rh), rh}})
	if !c.capAuthorizes(hk) {
		t.Error("a foreign quorum's recovery of hk ended this peer's grant to hk")
	}
	if _, ok := c.li.Get(localPeerToControllerCapPath(n.id.ContentHash)); ok {
		t.Error("a foreign quorum's recovery minted its new key this peer's controller cap")
	}
}

// §6's convergence point on the local-create road: Q's controller cert for n,
// signed, created by create_attestation at this agent → n's cap is minted, as
// an arrival or an invoked process_attestation would mint it. Until cut F
// go's local create ran phase 1 alone, so the cap waited for the next
// configure, and a renewal created here left its controller locked out at the
// first cert's expiry.
func TestCapLifetime_ALocalCreateRunsTheCapEffects(t *testing.T) {
	c := newCapSeat(t, 0x80)
	self := c.k(0x80 + 0x0e)
	n := c.k(0x85)
	a := makeIdentityCert(c.v.q, n.id.ContentHash, types.FunctionController, types.ModePublic)
	ent, _ := a.ToEntity()
	c.sign(c.v.a.kp, c.v.a.id, ent.ContentHash)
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
		t.Fatalf("fixture: create_attestation of Q's signed controller cert for n → %v %v", resp, err)
	}
	if !c.capAuthorizes(n.id.ContentHash) {
		t.Error("a local create of the anchor's controller cert minted no local peer→controller cap: §6 names a local create among the roads process_attestation converges")
	}
}
