package continuation

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestInstallCaveat1_ADispatchCapabilityThatDeniesAChildIsRefusedAtInstall —
// INSTALL-CAVEAT-1 (resume draft Am. 2 §10.2; py SA-PY-178): every advance
// mints its deliver_token as a child of the dispatch_capability (§3.6b), so
// install with a deliver_to runs -N rule 4 on that chain. A dispatch_capability
// carrying no_delegation is 403 capability_denied and nothing is stored; the
// same capability without the caveat installs. The installer's own leaf
// carries no caveat in either arm: the refusal is the dispatch_capability's.
//
// Mutation: drop the MintCaveatsFor check in handleInstall → the first arm
// installs.
func TestInstallCaveat1_ADispatchCapabilityThatDeniesAChildIsRefusedAtInstall(t *testing.T) {
	yes := true
	for _, arm := range []struct {
		name string
		cav  *types.DelegationCaveats
		want int
	}{{"no_delegation", &types.DelegationCaveats{NoDelegation: &yes}, 403}, {"control", nil, 200}} {
		t.Run(arm.name, func(t *testing.T) {
			env := newInstallEnv(t)
			if _, err := env.hctx.Store.Put(env.handler); err != nil {
				t.Fatal(err)
			}
			env.hctx.Origin = handler.OriginRequest
			env.hctx.AuthorHash = env.handler.ContentHash
			env.hctx.CallerCapability = am1Cap(t, env.handler, env.handler, "/*/*", nil)
			env.hctx.DeliverTokenGrant = inboxDeliverTokenGrant
			dc, err := types.CapabilityTokenData{
				Grants:            []types.GrantEntry{{Handlers: types.CapabilityScope{Include: []string{"*"}}, Resources: types.CapabilityScope{Include: []string{"*"}}, Operations: types.CapabilityScope{Include: []string{"put"}}}},
				Granter:           types.SingleSigGranter(env.handler.ContentHash),
				Grantee:           env.handler.ContentHash,
				CreatedAt:         1000,
				DelegationCaveats: arm.cav,
			}.ToEntity()
			if err != nil {
				t.Fatal(err)
			}
			env.hctx.Included[dc.ContentHash] = dc
			inbox := func(local crypto.PeerID) string { return "/" + string(local) + "/system/inbox/ic1" }
			cont, err := types.ContinuationData{
				Target: "/peer/system/tree", Operation: "put", DispatchCapability: dc.ContentHash,
				DeliverTo: &types.DeliverySpec{URI: inbox(env.hctx.LocalPeerID)},
			}.ToEntity()
			if err != nil {
				t.Fatal(err)
			}
			const at = "/peer/system/continuation/ic1"
			resp, err := env.h.handleInstall(context.Background(), makeInstallRequest(t, env.hctx, at, cont))
			if err != nil {
				t.Fatal(err)
			}
			bound := env.hctx.LocationIndex.Has(at)
			if arm.want == 403 {
				if resp.Status != 403 || errorCode(resp) != "capability_denied" || bound {
					t.Fatalf("install under a dispatch_capability carrying no_delegation: %d %q (bound %v), want 403 capability_denied and nothing stored", resp.Status, errorCode(resp), bound)
				}
				return
			}
			if resp.Status != 200 || !bound {
				t.Fatalf("control: %d %q (bound %v), want 200 and installed", resp.Status, errorCode(resp), bound)
			}
		})
	}
}

// TestInstallCaveat1Am3_TheChainIsResolvedAsTheAdvanceResolvesIt is resume
// draft Am. 3 §11: INSTALL-CAVEAT-1 resolves the dispatch_capability's chain
// exactly as the advance's mint does — the request's included, then what this
// peer holds — and runs before Bounded by the installer.
//   - a root minted under a capability this peer holds and the request does
//     not carry (stored authority), with no caveat: 200 (go resolved included
//     alone until 2026-12-10, could not follow minted_under, and refused it as
//     a chain that does not resolve);
//   - the same, the capability it was minted under carrying
//     max_delegation_depth 1, so the deliver_token would stand two below it:
//     403 capability_denied;
//   - a pattern deliver_to under a dispatch_capability carrying no_delegation:
//     403 capability_denied, the caveat's answer, never the bound's.
//
// Mutations: resolve with capability.CarriedResolver again → the first arm
// is 403; run the check after boundDeliverToByInstaller → the third arm is
// scope_exceeds_authority.
func TestInstallCaveat1Am3_TheChainIsResolvedAsTheAdvanceResolvesIt(t *testing.T) {
	yes := true
	one := uint64(1)
	run := func(t *testing.T, parentCav, dcCav *types.DelegationCaveats, deliverURI func(crypto.PeerID) string) (uint, string) {
		t.Helper()
		env := newInstallEnv(t)
		if _, err := env.hctx.Store.Put(env.handler); err != nil {
			t.Fatal(err)
		}
		env.hctx.Origin = handler.OriginRequest
		env.hctx.AuthorHash = env.handler.ContentHash
		env.hctx.CallerCapability = am1Cap(t, env.handler, env.handler, "/*/*", nil)
		env.hctx.DeliverTokenGrant = inboxDeliverTokenGrant
		grants := []types.GrantEntry{{Handlers: types.CapabilityScope{Include: []string{"*"}}, Resources: types.CapabilityScope{Include: []string{"*"}}, Operations: types.CapabilityScope{Include: []string{"put"}}}}
		data := types.CapabilityTokenData{Grants: grants, Granter: types.SingleSigGranter(env.handler.ContentHash),
			Grantee: env.handler.ContentHash, CreatedAt: 1000, DelegationCaveats: dcCav}
		if parentCav != nil || dcCav == nil {
			parent, err := types.CapabilityTokenData{Grants: grants, Granter: types.SingleSigGranter(env.handler.ContentHash),
				Grantee: env.handler.ContentHash, CreatedAt: 900, DelegationCaveats: parentCav}.ToEntity()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := env.hctx.Store.Put(parent); err != nil { // held here, not carried
				t.Fatal(err)
			}
			p := parent.ContentHash
			data.MintedUnder = &p
		}
		dc, err := data.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		env.hctx.Included[dc.ContentHash] = dc
		cont, err := types.ContinuationData{
			Target: "/peer/system/tree", Operation: "put", DispatchCapability: dc.ContentHash,
			DeliverTo: &types.DeliverySpec{URI: deliverURI(env.hctx.LocalPeerID)},
		}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		resp, err := env.h.handleInstall(context.Background(), makeInstallRequest(t, env.hctx, "/peer/system/continuation/ic1am3", cont))
		if err != nil {
			t.Fatal(err)
		}
		return resp.Status, errorCode(resp)
	}
	inbox := func(local crypto.PeerID) string { return "/" + string(local) + "/system/inbox/ic1am3" }
	pattern := func(local crypto.PeerID) string { return "/" + string(local) + "/system/inbox/*" }

	if st, code := run(t, nil, nil, inbox); st != 200 {
		t.Errorf("a root minted under a held capability the request does not carry, no caveat: %d %q, want 200", st, code)
	}
	if st, code := run(t, &types.DelegationCaveats{MaxDelegationDepth: &one}, nil, inbox); st != 403 || code != "capability_denied" {
		t.Errorf("minted under a held capability carrying max_delegation_depth 1: %d %q, want 403 capability_denied", st, code)
	}
	if st, code := run(t, nil, &types.DelegationCaveats{NoDelegation: &yes}, pattern); st != 403 || code != "capability_denied" {
		t.Errorf("a pattern deliver_to under a no_delegation dispatch_capability: %d %q, want 403 capability_denied", st, code)
	}
}
