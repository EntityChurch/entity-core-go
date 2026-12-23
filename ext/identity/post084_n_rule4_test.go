package identity

import (
	"testing"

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
