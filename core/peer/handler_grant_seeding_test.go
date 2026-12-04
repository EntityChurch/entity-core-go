package peer

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"
)

// scopedHandler is a compiled handler that declares an internal_scope, so it
// is minted a grant (S-15: exactly the scope it declares).
type scopedHandler struct{}

func (scopedHandler) Handle(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	return &handler.Response{}, nil
}
func (scopedHandler) Name() string { return "scopedHandler" }
func (scopedHandler) Manifest() types.HandlerManifestData {
	return types.HandlerManifestData{
		Pattern: scopedPattern,
		Name:    "scopedHandler",
		InternalScope: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"app/scoped/*"}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
		}},
	}
}

const scopedPattern = "app/scoped"

// Core post-0.8.3.25 B-2 (ruled 2026-10-13): a handler that declares no scope
// receives NO grant — bareHandler has no Manifest(), the shape of
// ext/signaling/node — while one that declares a scope receives exactly it.
// Dispatching the no-grant handler is pinned in core/protocol
// (TestHandlerGrant_NoScopeCompiledHandlerHasNoGrantAndAdmitsNothing).
func TestCreateHandlerGrants_NoScopeHandlerGetsNoGrant(t *testing.T) {
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	p, err := New(WithIdentity(kp), WithHandler("app/bare", bareHandler{}), WithHandler(scopedPattern, scopedHandler{}))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, ok := p.LocationIndex().Get("system/capability/grants/app/bare"); ok {
		t.Fatal("a handler that declares no scope was minted a grant (B-2: it receives none)")
	}
	if _, ok := p.LocationIndex().Get("system/capability/grants/system/tree"); ok {
		t.Fatal("system/tree declares no scope and was minted a grant (B-2)")
	}
	gh, ok := p.LocationIndex().Get("system/capability/grants/" + scopedPattern)
	if !ok {
		t.Fatal("a handler that declares a scope was minted no grant")
	}
	ge, _ := p.Store().Get(gh)
	gd, err := types.CapabilityTokenDataFromEntity(ge)
	if err != nil || len(gd.Grants) != 1 || gd.Grants[0].Resources.Include[0] != "app/scoped/*" {
		t.Fatalf("the scoped handler's grant is not exactly its declared scope: %+v (%v)", gd.Grants, err)
	}
}
