package handler

import (
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestLevel2RefusesAnUndecodablePrincipal: a principal capability that is
// present but is not a system/capability/token refuses both Level 2 path
// checks. Both returned nil (allow) on a decode failure until 2026-11-12, so a
// handler that set the propagated principal to any other entity before
// sub-dispatching switched its callee's Level 2 check off.
func TestLevel2RefusesAnUndecodablePrincipal(t *testing.T) {
	notACap, err := entity.NewEntity("system/text", []byte{0x63, 'a', 'b', 'c'})
	if err != nil {
		t.Fatalf("build entity: %v", err)
	}
	ctx := &HandlerContext{
		LocalPeerID:      rsTestPeer,
		HandlerPattern:   "system/tree",
		CallerCapability: notACap,
	}
	for name, check := range map[string]func(string, string) *Response{
		"CheckPathCapability": ctx.CheckPathCapability,
		"CheckCallerPath":     ctx.CheckCallerPath,
	} {
		resp := check("get", "/"+string(rsTestPeer)+"/served/x")
		if resp == nil || resp.Status != 403 {
			t.Errorf("%s: an undecodable principal must refuse 403, got %+v", name, resp)
		}
	}
}

// TestPost084H2_Level2RefusesAPrincipalOfAnotherTypeCarryingATokensFields is
// core -H DRAFT 1 H2 at the Level 2 path checks: "not decodable as a
// capability" includes the type. A principal of type primitive/any whose
// data is a token's, granted by X and covering X's app/*, reaches these
// checks without verify_capability_chain on the in-process road, so H1 alone
// does not refuse it. Control: the same data as a system/capability/token is
// allowed.
//
// Red before H2 at go: the checks decoded the fields and never read the type.
func TestPost084H2_Level2RefusesAPrincipalOfAnotherTypeCarryingATokensFields(t *testing.T) {
	local, _ := crypto.Generate()
	x, _ := crypto.Generate()
	xID, _ := x.IdentityEntity()
	raw, err := ecf.Encode(types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"*"}},
			Resources:  types.CapabilityScope{Include: []string{"app/*"}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
		}},
		Granter: types.SingleSigGranter(xID.ContentHash),
		Grantee: xID.ContentHash,
	})
	if err != nil {
		t.Fatal(err)
	}
	cs := store.NewMemoryContentStore()
	if _, err := cs.Put(xID); err != nil {
		t.Fatal(err)
	}
	xApp := "/" + string(x.PeerID()) + "/app/x"
	for _, typ := range []string{types.TypeCapToken, "primitive/any"} {
		principal, err := entity.NewEntity(typ, cbor.RawMessage(raw))
		if err != nil {
			t.Fatal(err)
		}
		hctx := &HandlerContext{Store: cs, LocalPeerID: local.PeerID(), CallerCapability: principal, HandlerPattern: "system/tree"}
		for name, check := range map[string]func(string, string) *Response{
			"CheckPathCapability": hctx.CheckPathCapability,
			"CheckCallerPath":     hctx.CheckCallerPath,
		} {
			resp := check("get", xApp)
			switch {
			case typ == types.TypeCapToken && resp != nil:
				t.Errorf("control, %s: a token covering X's app/* refused X's app/x (%d)", name, resp.Status)
			case typ != types.TypeCapToken && (resp == nil || resp.Status != 403):
				t.Errorf("%s: a %s principal carrying a token's fields was honored as a capability (-H H2)", name, typ)
			}
		}
		if _, err := hctx.CallerGranterFrame(); (err == nil) != (typ == types.TypeCapToken) {
			t.Errorf("CallerGranterFrame on a %s principal: err=%v", typ, err)
		}
		if may := hctx.principalMay(); may("system/tree", "get", xApp) != (typ == types.TypeCapToken) {
			t.Errorf("principalMay on a %s principal answered %v", typ, !(typ == types.TypeCapToken))
		}
	}
}
