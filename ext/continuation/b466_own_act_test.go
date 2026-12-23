package continuation

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// inboxDeliverTokenGrant is a DeliverTokenGrant: the one grant a deliver_to
// would have this peer mint, a receive at the named inbox path.
func inboxDeliverTokenGrant(d *types.DeliverySpec) (types.GrantEntry, error) {
	return types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/inbox"}},
		Resources:  types.CapabilityScope{Include: []string{d.URI}},
		Operations: types.CapabilityScope{Include: []string{d.EffectiveOperation()}},
	}, nil
}

func b466Cap(t *testing.T, granter, grantee entity.Entity, resource string) entity.Entity {
	t.Helper()
	ent, err := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"*"}},
			Resources:  types.CapabilityScope{Include: []string{resource}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
		}},
		Granter:   types.SingleSigGranter(granter.ContentHash),
		Grantee:   grantee.ContentHash,
		CreatedAt: 1000,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return ent
}

func errorCode(resp *handler.Response) string {
	var e types.ErrorData
	if resp.Status != 200 {
		_ = ecf.Decode(resp.Result.Data, &e)
	}
	return e.Code
}

// TestInstallDeliverToAuthoredByThisPeerIsBounded_B466: an install whose
// author is this peer is not therefore the peer's own act (core §5.2, §6.2).
// Before B-466 its deliver_to was bounded by nothing when the author was this
// peer: a request authored by this peer's identity, or a sub-dispatch whose
// author defaulted to it, had this peer mint a deliver_token for any inbox.
// Now a sub-dispatch at no authority is 403 capability_denied, and a
// deliver_to beyond the presented capability is 403 scope_exceeds_authority.
// The control is the same install under a capability that covers it.
func TestInstallDeliverToAuthoredByThisPeerIsBounded_B466(t *testing.T) {
	// resource "" presents no capability.
	install := func(t *testing.T, resource string) *handler.Response {
		t.Helper()
		env := newInstallEnv(t)
		// The inbox is this peer's own: another peer's is refused 400
		// missing_deliver_token before any authority is read
		// (CONTINUATION Am. 1 §9.1; TestDeliverToOnAnotherPeersInbox_Am1_9_1).
		inbox := "/" + string(env.hctx.LocalPeerID) + "/system/inbox/b466"
		if _, err := env.hctx.Store.Put(env.handler); err != nil {
			t.Fatal(err)
		}
		env.hctx.Origin = handler.OriginRequest
		env.hctx.AuthorHash = env.handler.ContentHash
		if resource != "" {
			env.hctx.CallerCapability = b466Cap(t, env.handler, env.handler, resource)
		}
		env.hctx.DeliverTokenGrant = inboxDeliverTokenGrant
		dispatchCap := env.makeCap(t, env.handler.ContentHash, env.handler.ContentHash, nil)
		cont, err := types.ContinuationData{
			Target: "/peer/system/tree", Operation: "put", DispatchCapability: dispatchCap.ContentHash,
			DeliverTo: &types.DeliverySpec{URI: inbox},
		}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		resp, err := env.h.handleInstall(context.Background(), makeInstallRequest(t, env.hctx, "/peer/system/continuation/b466", cont))
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	if resp := install(t, ""); resp.Status != 403 || errorCode(resp) != "capability_denied" {
		t.Fatalf("authored by this peer at no authority: %d %q, want 403 capability_denied", resp.Status, errorCode(resp))
	}
	if resp := install(t, "/peer/app/*"); resp.Status != 403 || errorCode(resp) != "scope_exceeds_authority" {
		t.Fatalf("authored by this peer, deliver_to beyond the capability it presents: %d %q, want 403 scope_exceeds_authority", resp.Status, errorCode(resp))
	}
	if resp := install(t, "/*/*"); resp.Status != 200 {
		t.Fatalf("control, deliver_to within the presented capability: %d %q, want 200", resp.Status, errorCode(resp))
	}
}

// TestResumeDeliverToAuthoredByThisPeerIsBounded_B466 is the same rule at
// resume, which has this peer mint the same deliver_token an install's
// deliver_to does. A refused resume leaves the suspended entity resumable.
func TestResumeDeliverToAuthoredByThisPeerIsBounded_B466(t *testing.T) {
	const at = "system/continuation/suspended/b466"
	resume := func(t *testing.T, resource string) (*handler.Response, *handler.HandlerContext) {
		t.Helper()
		kp, _ := crypto.Generate()
		local, _ := kp.IdentityEntity()
		hctx := newTestContext()
		if _, err := hctx.Store.Put(local); err != nil {
			t.Fatal(err)
		}
		hctx.Origin = handler.OriginRequest
		hctx.LocalPeerID, hctx.LocalIdentityHash, hctx.AuthorHash = kp.PeerID(), local.ContentHash, local.ContentHash
		if resource != "" {
			hctx.CallerCapability = b466Cap(t, local, local, resource)
		}
		hctx.DeliverTokenGrant = inboxDeliverTokenGrant
		hctx.MintDeliverToken = func(string, ...handler.ExecuteOption) (handler.DeliverToken, *handler.Response) {
			return handler.DeliverToken{}, nil
		}
		hctx.Execute = func(_ context.Context, _, _ string, _ entity.Entity, _ ...handler.ExecuteOption) (*handler.Response, error) {
			res, _ := entity.NewEntity("primitive/any", cbor.RawMessage{0xf6})
			return &handler.Response{Status: 200, Result: res}, nil
		}
		storeSuspended(t, hctx, at, types.ContinuationSuspendedData{
			Target: "system/tree", Operation: "put", Params: cbor.RawMessage{0xa0}, Reason: "ttl_exhausted", ChainID: "chain-b466",
			OriginalAuthor: local.ContentHash, SuspendedAt: 1709500000000,
		})
		params, err := types.ContinuationResumeRequestData{DeliverTo: &types.DeliverySpec{URI: "/" + string(kp.PeerID()) + "/system/inbox/b466"}}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		hctx.Resource = &types.ResourceTarget{Targets: []string{at}}
		resp, err := NewHandler().Handle(context.Background(), &handler.Request{Path: at, Operation: "resume", Params: params, Context: hctx})
		if err != nil {
			t.Fatal(err)
		}
		return resp, hctx
	}
	for _, arm := range []struct {
		name, resource, code string
	}{
		{"authored by this peer at no authority", "", "capability_denied"},
		{"authored by this peer, deliver_to beyond the capability it presents", "/peer/app/*", "scope_exceeds_authority"},
	} {
		resp, hctx := resume(t, arm.resource)
		if resp.Status != 403 || errorCode(resp) != arm.code {
			t.Fatalf("%s: %d %q, want 403 %s", arm.name, resp.Status, errorCode(resp), arm.code)
		}
		if _, ok := hctx.LocationIndex.Get(at); !ok {
			t.Fatalf("%s: a refused resume consumed the suspended entity", arm.name)
		}
	}
	if resp, _ := resume(t, "/*/*"); resp.Status != 200 {
		t.Fatalf("control, deliver_to within the presented capability: %d %q, want 200", resp.Status, errorCode(resp))
	}
}
