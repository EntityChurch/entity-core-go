package handler

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestCallerPathReadsTheGranterFrame pins rev 13 §5 (§6.3 in the granter's
// frame, keystone F93): a capability granted by X whose resources are
// `app/*` names X's app. At this peer it does not cover /{local}/app/x, and
// it does cover /{X}/app/x. Until rev 13 both helpers read it in the local
// frame and answered the other way round. A granter that does not resolve
// refuses (S-10).
func TestCallerPathReadsTheGranterFrame(t *testing.T) {
	local, _ := crypto.Generate()
	x, _ := crypto.Generate()
	xID, _ := x.IdentityEntity()
	callee, _ := crypto.Generate()
	calleeID, _ := callee.IdentityEntity()
	capEnt, err := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"app/*"}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
		}},
		Granter: types.SingleSigGranter(xID.ContentHash),
		Grantee: calleeID.ContentHash,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	cs := store.NewMemoryContentStore()
	if _, err := cs.Put(xID); err != nil {
		t.Fatal(err)
	}
	hctx := &HandlerContext{Store: cs, LocalPeerID: local.PeerID(), CallerCapability: capEnt, HandlerPattern: "system/tree"}
	localApp := "/" + string(local.PeerID()) + "/app/x"
	xApp := "/" + string(x.PeerID()) + "/app/x"
	for name, check := range map[string]func(string, string) *Response{
		"CheckCallerPath": hctx.CheckCallerPath, "CheckPathCapability": hctx.CheckPathCapability,
	} {
		if resp := check("get", localApp); resp == nil {
			t.Errorf("%s: X's app/* covered the local peer's app/x — read in the local frame", name)
		}
		if resp := check("get", xApp); resp != nil {
			t.Errorf("%s: X's app/* did not cover X's app/x (status %d)", name, resp.Status)
		}
	}
	unresolved := &HandlerContext{Store: store.NewMemoryContentStore(), LocalPeerID: local.PeerID(), CallerCapability: capEnt, HandlerPattern: "system/tree"}
	if resp := unresolved.CheckCallerPath("get", xApp); resp == nil {
		t.Error("a granter that does not resolve was not refused")
	}
}
