package peer

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// mirrorHandler sub-dispatches a system/tree put at whatever path it is given.
// scope is its manifest InternalScope; nil means it declares none, and since
// core post-0.8.3.25 rev 14 S-15 it then runs under an EMPTY grant (the §6.9
// default self-grant is deleted), which is what the first and last tests pin.
type mirrorHandler struct {
	target string
	scope  []types.GrantEntry

	sawResources []string // Resources.Include of the ceiling it actually ran under
	sawPeersNil  bool     // whether the ceiling's Peers dimension was absent
}

func (h *mirrorHandler) Name() string { return "ceiling-mirror" }

func (h *mirrorHandler) Manifest() types.HandlerManifestData {
	return types.HandlerManifestData{
		Pattern:       "app/ceiling-mirror",
		Name:          "ceiling-mirror",
		Operations:    map[string]types.HandlerOperationSpec{"sync": {}},
		InternalScope: h.scope,
	}
}

func (h *mirrorHandler) RegisterTypes(r *types.TypeRegistry) {}

func (h *mirrorHandler) Handle(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context

	// Record the ceiling this sub-dispatch will be gated on, so a failure
	// reports the actual grant rather than an inferred one.
	if capData, err := types.CapabilityTokenDataFromEntity(hctx.HandlerGrant); err == nil && len(capData.Grants) > 0 {
		h.sawResources = capData.Grants[0].Resources.Include
		h.sawPeersNil = capData.Grants[0].Peers == nil
	}

	raw, _ := ecf.Encode(map[string]string{"content": "mirrored"})
	doc, err := entity.NewEntity("test/doc", cbor.RawMessage(raw))
	if err != nil {
		return nil, err
	}
	if _, err := hctx.Store.Put(doc); err != nil {
		return nil, err
	}
	putReq, putRes, err := tree.CreatePutRequest(h.target, &doc)
	if err != nil {
		return nil, err
	}
	return hctx.Execute(ctx, "system/tree", "put", putReq, handler.WithResource(putRes))
}

// openEntryCap mints a wide, self-signed capability for the ENTRY dispatch, so
// that what these tests measure is the handler-grant ceiling on the sub-dispatch
// and never the entry check. Resources use the cross-peer "/*/*" form
// deliberately (bare "*" is peer-local; §5.5 / PR-8).
func openEntryCap(t *testing.T, p *Peer) entity.Entity {
	t.Helper()
	identity := p.Identity()
	capData := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"*"}},
			Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
			Peers:      &types.CapabilityScope{Include: []string{"*"}},
		}},
		Granter:   types.SingleSigGranter(identity.ContentHash),
		Grantee:   identity.ContentHash,
		CreatedAt: 1,
	}
	ent, err := capData.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Store().Put(ent); err != nil {
		t.Fatal(err)
	}
	return ent
}

// TestUndeclaredHandlerGetsEmptyGrantForeignNamespace pins core post-0.8.3.25
// rev 14 S-15 (K-37's own-handler arm) on the in-process sub-dispatch path: a
// handler the peer registers itself that declares no InternalScope receives an
// EMPTY grant, so a system/tree:put it sub-dispatches — here at a
// foreign-namespace path — is 403 capability_denied. Until rev 14 it ran under
// the /*/* default self-grant and this test asserted 200.
//
// The CONTROL — the identical binding written through the bootstrap
// LocationIndex path — proves the store holds the foreign namespace, so the
// 403 is the grant and not a store refusal.
func TestUndeclaredHandlerGetsEmptyGrantForeignNamespace(t *testing.T) {
	localKP, _ := crypto.Generate()
	remoteKP, _ := crypto.Generate()
	remoteID := remoteKP.PeerID()

	target := "/" + string(remoteID) + "/app/test/ceiling-mirror/doc"
	mirror := &mirrorHandler{target: target} // declares nothing → empty grant

	p, err := New(WithIdentity(localKP), WithHandler("app/ceiling-mirror", mirror))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	rawC, _ := ecf.Encode(map[string]string{"content": "bootstrap"})
	ctl, _ := entity.NewEntity("test/doc", cbor.RawMessage(rawC))
	if _, err := p.Store().Put(ctl); err != nil {
		t.Fatal(err)
	}
	ctlPath := "/" + string(remoteID) + "/app/test/ceiling-mirror/bootstrap"
	if err := p.LocationIndex().Set(ctlPath, ctl.ContentHash); err != nil {
		t.Fatalf("CONTROL failed: the bootstrap path could not bind a foreign-namespace entity at %s: %v", ctlPath, err)
	}

	resp, err := p.Dispatcher().DispatchLocalExecute(context.Background(), protocol.LocalExecuteRequest{
		URI:              "app/ceiling-mirror",
		Operation:        "sync",
		Params:           entity.Entity{},
		CallerCapability: openEntryCap(t, p),
	})
	if err != nil {
		t.Fatalf("dispatch: %v", err)
	}
	if resp.Status != 403 {
		t.Fatalf("a handler declaring no scope sub-dispatched system/tree:put at a foreign-namespace path and got %d, want 403 — it holds a grant it did not declare (rev 14 S-15)", resp.Status)
	}
	if _, ok := p.LocationIndex().Get(target); ok {
		t.Fatalf("the refused sub-dispatch bound %s anyway", target)
	}
	if len(mirror.sawResources) != 0 {
		t.Fatalf("the handler's grant carries resources %v; want an empty grant", mirror.sawResources)
	}
}

// TestNarrowHandlerScopeStillBoundsForeignNamespace is the narrow-deputy
// control for the test above. Widening the DEFAULT and putting a hole in D1
// (§5.2 Dimension 3 on the in-process path) are one edit apart, so both
// directions are pinned: a handler that declares its own NARROW InternalScope
// must still be refused a write outside it, foreign namespace or not.
//
// Teeth: this goes 200 if the D1 resource check is neutered (revert
// makeLocalExecute's ExecuteData to omit Resource, as it was before 49d4a03),
// and it goes 200 if someone "fixes" the ceiling by widening every grant rather
// than only the default.
func TestNarrowHandlerScopeStillBoundsForeignNamespace(t *testing.T) {
	localKP, _ := crypto.Generate()
	remoteKP, _ := crypto.Generate()
	remoteID := remoteKP.PeerID()

	target := "/" + string(remoteID) + "/app/test/ceiling-mirror/doc"
	mirror := &mirrorHandler{
		target: target,
		// Narrow, and peer-relative on purpose: this handler asked to be
		// confined to its own namespace under app/mine/*.
		scope: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"app/mine/*"}},
			Operations: types.CapabilityScope{Include: []string{"put", "get"}},
		}},
	}

	p, err := New(WithIdentity(localKP), WithHandler("app/ceiling-mirror", mirror))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	resp, err := p.Dispatcher().DispatchLocalExecute(context.Background(), protocol.LocalExecuteRequest{
		URI:              "app/ceiling-mirror",
		Operation:        "sync",
		Params:           entity.Entity{},
		CallerCapability: openEntryCap(t, p),
	})
	if err != nil {
		t.Fatalf("dispatch: %v", err)
	}
	if resp.Status != 403 {
		t.Fatalf("a handler whose declared InternalScope is Resources=[app/mine/*] sub-dispatched system/tree:put at %q and got %d, want 403 — §5.2 Dimension 3 no longer bounds the in-process path (that is D1, 49d4a03), or the default-grant widening leaked onto declared scopes",
			target, resp.Status)
	}
	if _, ok := p.LocationIndex().Get(target); ok {
		t.Fatalf("the refused write LANDED at %s", target)
	}
}

// TestNarrowHandlerScopeStillBoundsOwnNamespace is the second half of the
// narrow-deputy control: the same declared scope must also refuse an
// out-of-scope write inside the peer's OWN namespace. Without this row a
// "fix" that special-cased foreign namespaces would pass the row above.
func TestNarrowHandlerScopeStillBoundsOwnNamespace(t *testing.T) {
	localKP, _ := crypto.Generate()

	mirror := &mirrorHandler{
		target: "app/yours/doc", // peer-relative -> /{local}/app/yours/doc
		scope: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"app/mine/*"}},
			Operations: types.CapabilityScope{Include: []string{"put", "get"}},
		}},
	}

	p, err := New(WithIdentity(localKP), WithHandler("app/ceiling-mirror", mirror))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	resp, err := p.Dispatcher().DispatchLocalExecute(context.Background(), protocol.LocalExecuteRequest{
		URI:              "app/ceiling-mirror",
		Operation:        "sync",
		Params:           entity.Entity{},
		CallerCapability: openEntryCap(t, p),
	})
	if err != nil {
		t.Fatalf("dispatch: %v", err)
	}
	if resp.Status != 403 {
		t.Fatalf("a handler scoped to app/mine/* wrote app/yours/doc in its OWN namespace and got %d, want 403 — §5.2 Dimension 3 is not bounding the in-process path", resp.Status)
	}
}

// TestUndeclaredHandlerGetsEmptyGrantOwnNamespace is the own-namespace half:
// with no declared scope the handler cannot write its own peer's paths either
// (rev 14 S-15, K-37: "a tree:get it sub-dispatches → 403 capability_denied").
func TestUndeclaredHandlerGetsEmptyGrantOwnNamespace(t *testing.T) {
	localKP, _ := crypto.Generate()

	mirror := &mirrorHandler{target: "app/test/ceiling-mirror/local-doc"}
	p, err := New(WithIdentity(localKP), WithHandler("app/ceiling-mirror", mirror))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	resp, err := p.Dispatcher().DispatchLocalExecute(context.Background(), protocol.LocalExecuteRequest{
		URI:              "app/ceiling-mirror",
		Operation:        "sync",
		Params:           entity.Entity{},
		CallerCapability: openEntryCap(t, p),
	})
	if err != nil {
		t.Fatalf("dispatch: %v", err)
	}
	if resp.Status != 403 {
		t.Fatalf("a handler declaring no scope wrote its OWN peer-relative path and got %d, want 403 (rev 14 S-15)", resp.Status)
	}
	if _, ok := p.LocationIndex().Get("app/test/ceiling-mirror/local-doc"); ok {
		t.Fatal("the refused sub-dispatch bound the local path anyway")
	}
}
