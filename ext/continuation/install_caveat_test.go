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
