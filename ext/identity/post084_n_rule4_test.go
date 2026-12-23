package identity

import (
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestPost084NRule4_IdentityConfigureIsJudgedAsADelegationFromTheCaller is
// core -N DRAFT 1 rule 4 at IDENTITY configure, a mint an extension makes on
// the caller's behalf (§6.2 Mints at a caller's request): controller caps
// are tokens this peer mints under the record the caller's capability bounds.
//
//   - a caller capability carrying no_delegation, non-empty controller_grants
//     → 403 capability_denied, no peer_config; empty controller_grants pass
//     nothing on → 200;
//   - a caller capability carrying max_delegation_depth 2 → a controller cap
//     minted under the record (the arrival road, which re-reads it) carries
//     max_delegation_depth 1: the record sits where a child of the caller's
//     capability would, as a handshake token sits where its policy entry
//     does. Control: a caveat-free caller → a cap with no caveats.
//
// Red before: configure read scope, time and revocation only.
func TestPost084NRule4_IdentityConfigureIsJudgedAsADelegationFromTheCaller(t *testing.T) {
	withCaveats := func(f *recordFixture, cav *types.DelegationCaveats) entity.Entity {
		t.Helper()
		ent, err := types.CapabilityTokenData{
			Grants:            []types.GrantEntry{grantOn("system/type/*")},
			Granter:           types.SingleSigGranter(f.local.ContentHash),
			Grantee:           f.callerID.ContentHash,
			DelegationCaveats: cav,
		}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		return ent
	}
	yes := true
	f := newRecordFixture(t)
	noDel := withCaveats(f, &types.DelegationCaveats{NoDelegation: &yes})
	if st, code := f.configure(noDel, types.IdentityConfigureRequestData{TrustsQuorum: f.qID, ControllerGrants: []types.GrantEntry{grantOn("system/type/*")}}); st != 403 || code != "capability_denied" {
		t.Errorf("configure under a no_delegation caller: %d %q, want 403 capability_denied", st, code)
	}
	if _, ok := loadPeerConfig(f.cs, f.li); ok {
		t.Fatal("a refused configure persisted peer_config")
	}
	if st, code := f.configure(noDel, types.IdentityConfigureRequestData{TrustsQuorum: f.qID, ControllerGrants: []types.GrantEntry{}}); st != 200 {
		t.Errorf("control: empty controller_grants under a no_delegation caller: %d %q, want 200", st, code)
	}

	two := uint64(2)
	for _, tc := range []struct {
		cav  *types.DelegationCaveats
		want *uint64
	}{{&types.DelegationCaveats{MaxDelegationDepth: &two}, func() *uint64 { v := uint64(1); return &v }()}, {nil, nil}} {
		f := newRecordFixture(t)
		cc := withCaveats(f, tc.cav)
		f.configureUnder(cc)
		ctl := f.controllerArrives(cc)
		cap, ok := f.controllerCap(ctl)
		if !ok {
			t.Fatal("no controller cap minted")
		}
		var got *uint64
		if cap.DelegationCaveats != nil {
			got = cap.DelegationCaveats.MaxDelegationDepth
		}
		if (got == nil) != (tc.want == nil) || (got != nil && *got != *tc.want) {
			t.Errorf("caller caveats %+v: the controller cap carries %v, want %v", tc.cav, got, tc.want)
		}
	}
}

// TestPost084NAm1_AControllerCapLivesWithinTheCallersTTL is core -N Am. 1
// §10.5 (A-64-1 (4)) at IDENTITY: a controller cap is held by the
// controller, so it is a child of the caller's presented leaf and lives
// within the leaf chain's least max_delegation_ttl, clamped at its own mint.
// The record is not clamped (§10.3). "The same terms" are the terms the
// caller sets (grants, grantee, link): a re-apply reuses the cap still
// within its own bound and never re-clamps it; a cap that has ended is not
// the grant, and a fresh one is minted.
//
//   - a caller carrying max_delegation_ttl 60000 and no expires_at → the cap
//     expires exactly at created_at + 60000, peer_config carries none;
//   - re-applying the same configure → the same cap at the slot;
//   - control: a caveat-free caller → a cap with no expires_at;
//   - a caller carrying max_delegation_ttl 1 → once the cap has ended, a
//     re-apply mints a fresh one.
//
// Red before: the clamp was not applied to controller caps (owed, -09-h).
func TestPost084NAm1_AControllerCapLivesWithinTheCallersTTL(t *testing.T) {
	ttlCaller := func(f *recordFixture, ttl uint64) entity.Entity {
		t.Helper()
		ent, err := types.CapabilityTokenData{
			Grants:            []types.GrantEntry{grantOn("system/type/*")},
			Granter:           types.SingleSigGranter(f.local.ContentHash),
			Grantee:           f.callerID.ContentHash,
			DelegationCaveats: &types.DelegationCaveats{MaxDelegationTTL: &ttl},
		}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		return ent
	}

	f := newRecordFixture(t)
	cc := ttlCaller(f, 60_000)
	f.configureUnder(cc)
	ctl := f.controllerArrives(cc)
	cap, ok := f.controllerCap(ctl)
	if !ok {
		t.Fatal("no controller cap minted")
	}
	if cap.ExpiresAt == nil || *cap.ExpiresAt != cap.CreatedAt+60_000 {
		t.Fatalf("the controller cap under a max_delegation_ttl 60000 caller expires at %v (created_at %d), want exactly created_at + 60000", cap.ExpiresAt, cap.CreatedAt)
	}
	if pc := f.peerConfig(); pc.ExpiresAt != nil {
		t.Fatalf("peer_config carries expires_at %d: the clamp binds what is held, never the record (§10.3)", *pc.ExpiresAt)
	}
	first := f.slotCap(ctl)
	time.Sleep(3 * time.Millisecond) // a fresh mint now would clamp later
	f.configureUnder(cc)
	if again := f.slotCap(ctl); again != first {
		t.Fatalf("re-applying the same configure minted %s over %s: a cap still within its own bound is the grant, never re-clamped", again, first)
	}

	g := newRecordFixture(t)
	free := g.callerCap(nil)
	g.configureUnder(free)
	c2 := g.controllerArrives(free)
	if cap, ok := g.controllerCap(c2); !ok || cap.ExpiresAt != nil {
		t.Fatalf("control: a caveat-free caller's controller cap expires at %v (ok %v), want none", cap.ExpiresAt, ok)
	}

	h := newRecordFixture(t)
	short := ttlCaller(h, 1)
	h.configureUnder(short)
	c3 := h.controllerArrives(short)
	ended := h.slotCap(c3)
	time.Sleep(5 * time.Millisecond)
	h.configureUnder(short)
	if again := h.slotCap(c3); again == ended {
		t.Fatal("a re-apply rebound a controller cap that has ended: a cap past its expires_at is not within its own bound")
	}
}

// TestPost084NAm3_AControllerCapLeftWithNoLifetimeIsNeverMinted is core -N
// Am. 3 §12 at IDENTITY: rule 4's clamp does not exempt a controller cap from
// §6.2 rule 2. Under a caller chain carrying max_delegation_ttl 0:
//   - configure with no live controller mints nothing and answers 200;
//   - a controller arriving under that record mints nothing, and the effect
//     reports the refusal (cap_issue_failed);
//   - configure again, the controller now live, is 403 capability_expired
//     before its first write.
//
// Control: the same steps under max_delegation_ttl 60000 mint the cap.
// Mutations: drop grantController's empty-interval refusal → the arrival mints
// an already-expired cap; drop configure's → configure answers 200 (or 500).
func TestPost084NAm3_AControllerCapLeftWithNoLifetimeIsNeverMinted(t *testing.T) {
	under := func(f *recordFixture, ttl uint64) entity.Entity {
		t.Helper()
		ent, err := types.CapabilityTokenData{
			Grants:            []types.GrantEntry{grantOn("system/type/*")},
			Granter:           types.SingleSigGranter(f.local.ContentHash),
			Grantee:           f.callerID.ContentHash,
			DelegationCaveats: &types.DelegationCaveats{MaxDelegationTTL: &ttl},
		}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		return ent
	}

	f := newRecordFixture(t)
	zero := under(f, 0)
	f.configureUnder(zero)
	ctl, fails := f.arriveController(zero)
	if _, ok := f.controllerCap(ctl); ok {
		t.Fatal("a controller arriving under a max_delegation_ttl 0 record was minted a cap that is already expired")
	}
	if len(fails) != 1 || fails[0].errCode != "cap_issue_failed" {
		t.Fatalf("the arrival's refused mint reported %+v, want one cap_issue_failed", fails)
	}
	if st, code := f.configure(zero, types.IdentityConfigureRequestData{TrustsQuorum: f.qID, ControllerGrants: []types.GrantEntry{grantOn("system/type/*")}}); st != 403 || code != "capability_expired" {
		t.Fatalf("configure under a max_delegation_ttl 0 chain with a live controller: %d %q, want 403 capability_expired", st, code)
	}
	if _, ok := f.controllerCap(ctl); ok {
		t.Fatal("a refused configure minted a controller cap")
	}

	g := newRecordFixture(t)
	ok60 := under(g, 60_000)
	g.configureUnder(ok60)
	c := g.controllerArrives(ok60)
	if _, ok := g.controllerCap(c); !ok {
		t.Fatal("control: no controller cap under a max_delegation_ttl 60000 chain")
	}
}
