package identity

import (
	"go.entitychurch.org/entity-core-go/ext/attestation"
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// IDENTITY repair set §7.9 (cut E, E-2), in process: the five arms its "what a
// check set must drive" names. The wire rows are identity_granted_caps_* in
// cmd/internal/validate; these pin the same verdicts at the handler, plus the
// retention the over-revocation arm depends on.

// callerCapN is the fixture's caller capability, distinguished by n so two
// configures carry two links.
func (f *recordFixture) callerCapN(n uint64) entity.Entity {
	f.t.Helper()
	ent, err := types.CapabilityTokenData{
		Grants:    []types.GrantEntry{grantOn("system/type/*")},
		Granter:   types.SingleSigGranter(f.local.ContentHash),
		Grantee:   f.callerID.ContentHash,
		CreatedAt: n,
	}.ToEntity()
	if err != nil {
		f.t.Fatal(err)
	}
	return ent
}

func (f *recordFixture) configureUnder(cc entity.Entity) {
	f.t.Helper()
	if st, code := f.configure(cc, types.IdentityConfigureRequestData{TrustsQuorum: f.qID, ControllerGrants: []types.GrantEntry{grantOn("system/type/*")}}); st != 200 {
		f.t.Fatalf("configure: %d %q", st, code)
	}
}

func (f *recordFixture) revokeToken(token hash.Hash) {
	f.t.Helper()
	path := capability.RevocationPathFor(token)
	marker, _ := types.CapabilityRevocationData{Token: token, Reason: "test", RevokedAt: capability.FreshnessNow()}.ToEntity()
	f.cs.Put(marker)
	f.li.Set(path, marker.ContentHash)
	f.h.OnTreeChange(store.TreeChangeEvent{Path: "/" + string(f.kp.PeerID()) + "/" + path, Hash: marker.ContentHash, ChangeType: store.ChangeCreated})
}

// admitted: the cap is held and unmarked, so its controller's presentation is
// admitted as far as revocation goes.
func (f *recordFixture) admitted(capHash hash.Hash) bool {
	ent, ok := f.cs.Get(capHash)
	return ok && !capability.IsRevoked(ent, capability.RevocationContext{ContentStore: f.cs, LocationIndex: f.li})
}

func (f *recordFixture) slotCap(controller hash.Hash) hash.Hash {
	f.t.Helper()
	h, ok := f.li.Get(localPeerToControllerCapPath(controller))
	if !ok {
		f.t.Fatal("no controller cap is bound at the slot")
	}
	return h
}

// twoRecords: caller 1 (no expires_at) configures and C arrives, minting K1
// under link 1; caller 2 configures, and phase 4 mints K1′ for C under link 2,
// bound over K1 at C's slot.
func twoRecords(t *testing.T) (f *recordFixture, cc1, cc2 entity.Entity, c, k1, k1p hash.Hash) {
	f = newRecordFixture(t)
	cc1, cc2 = f.callerCapN(1), f.callerCapN(2)
	f.configureUnder(cc1)
	c = f.controllerArrives(cc1)
	k1 = f.slotCap(c)
	f.configureUnder(cc2)
	k1p = f.slotCap(c)
	if k1 == k1p {
		t.Fatal("fixture: the second record re-used the first record's cap; two links must give two caps")
	}
	return
}

// The measured escape (py A-PY-09a-1): caller 1's token is revoked → K1 is
// refused, though the bound record is caller 2's and K1 is no longer at any
// slot; K1′ is admitted. Until cut E go recomputed the current record's cap
// and compared hashes, so K1 was never marked.
func TestGrantedCaps_TheMeasuredEscape(t *testing.T) {
	f, cc1, _, _, k1, k1p := twoRecords(t)
	f.revokeToken(cc1.ContentHash)
	if f.admitted(k1) {
		t.Error("caller 1's token is revoked and K1, minted from caller 1's replaced record, is still admitted: it fails open (repair set §7.9)")
	}
	if !f.admitted(k1p) {
		t.Error("K1′, minted under caller 2's live link, was marked")
	}
}

// §6.4's arm: two configures both mint for C, then C's cert is revoked → K1
// and K1′ are both refused. Until cut E the cascade walked the slots, and K1
// was at none.
func TestGrantedCaps_SixFourMarksEveryCapForTheGrantee(t *testing.T) {
	f, cc1, _, c, k1, k1p := twoRecords(t)
	// The by-grantee arm: a cert naming C outside the anchor.
	f.h.cascadeCapCleanupOnRevoke(f.hctx(cc1), attestation.AttestationRef{Data: types.AttestationData{Attested: c}})
	if f.admitted(k1) || f.admitted(k1p) {
		t.Errorf("C's cert is revoked: K1 admitted=%v, K1′ admitted=%v; both must be refused (repair set §7.9 rule 2)", f.admitted(k1), f.admitted(k1p))
	}
	sig := types.InvariantSignaturePath(string(f.kp.PeerID()), k1p)
	if _, ok := f.li.Get(sig); !ok {
		t.Error("the cascade removed the cap's signature: §6.4 (v3.11) removes none")
	}
}

// The lockout control (G-09d-1): a record's link is revoked, then a second
// caller with the same grants configures → the new controller cap is
// admitted. Until cut E created_at was 0, so the re-mint was the revoked cap.
func TestGrantedCaps_NoLockout(t *testing.T) {
	f := newRecordFixture(t)
	cc1, cc2 := f.callerCapN(1), f.callerCapN(2)
	f.configureUnder(cc1)
	c := f.controllerArrives(cc1)
	k1 := f.slotCap(c)
	f.revokeToken(cc1.ContentHash)
	if f.admitted(k1) {
		t.Fatal("fixture: K1 survived its link's revocation")
	}
	f.configureUnder(cc2)
	k2 := f.slotCap(c)
	if k2 == k1 {
		t.Fatal("the second record minted the revoked cap again: the controller is locked out (repair set §7.9 rule 4)")
	}
	if !f.admitted(k2) {
		t.Error("the new controller cap is marked")
	}
}

// Over-revocation control: a cap from an earlier record whose link still
// holds is not marked when a later record's link is revoked — and the earlier
// link is still retained once its record is replaced, so its cascade still
// reads it as live rather than as unresolvable.
func TestGrantedCaps_NoOverRevocation(t *testing.T) {
	f, cc1, cc2, _, k1, k1p := twoRecords(t)
	if !noStoreErr(store.Retained(f.cs, cc1.ContentHash)) {
		t.Fatal("caller 1's record was replaced and its link is no longer retained: a collected link reads as revoked, and K1 would be marked for a revocation that never happened")
	}
	f.revokeToken(cc2.ContentHash)
	if f.admitted(k1p) {
		t.Fatal("fixture: K1′ survived its link's revocation")
	}
	if !f.admitted(k1) {
		t.Error("K1, minted under caller 1's link that still holds, was marked when caller 2's link was revoked")
	}
}

// Self-rooted control: a controller configures under its own controller cap
// → its new cap is admitted. The new record's link is K1 itself; nothing
// marks K1, so nothing marks what was minted under it. py's declined rule
// (replacing the record revokes what it minted) locked this controller out.
// Then the re-entry: K1 revoked ends the record minted under it (rule 2).
func TestGrantedCaps_SelfRooted(t *testing.T) {
	f := newRecordFixture(t)
	cc := f.callerCapN(1)
	f.configureUnder(cc)
	c := f.controllerArrives(cc)
	k1 := f.slotCap(c)
	k1Ent, _ := f.cs.Get(k1)

	// The controller presents K1 to configure.
	hc := f.hctx(k1Ent)
	hc.AuthorHash = c
	params, _ := types.IdentityConfigureRequestData{TrustsQuorum: f.qID, ControllerGrants: []types.GrantEntry{grantOn("system/type/*")}}.ToEntity()
	resp, err := f.h.Handle(t.Context(), &handler.Request{Operation: "configure", Params: params, Context: hc})
	if err != nil || resp.Status != 200 {
		t.Fatalf("a controller configuring under its own controller cap: %v %v", resp, err)
	}
	if pc := f.peerConfig(); pc.MintedUnder == nil || *pc.MintedUnder != k1 {
		t.Fatalf("the record's link is not K1: %v", pc.MintedUnder)
	}
	k2 := f.slotCap(c)
	if k2 == k1 {
		t.Fatal("fixture: the self-rooted record re-used K1; the new link must give a new cap")
	}
	if !f.admitted(k1) || !f.admitted(k2) {
		t.Errorf("self-rooted: K1 admitted=%v, K2 admitted=%v; both must be (repair set §7.9)", f.admitted(k1), f.admitted(k2))
	}

	f.revokeToken(cc.ContentHash)
	if f.admitted(k1) {
		t.Error("K1's own link (the caller's token) is revoked and K1 is admitted")
	}
	if f.admitted(k2) {
		t.Error("K1 is marked and K2, minted under a record whose link is K1, is admitted: a cascade's marker must re-enter it (repair set §7.9 rule 2)")
	}
}
