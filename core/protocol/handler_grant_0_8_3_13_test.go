package protocol

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// 0.8.3.13: the handler's OWN grant is validated AFTER check_permission and
// BEFORE the handler step. A missing or invalid grant refuses dispatch with
// 403 permission_denied for EVERY handler — language-native included. The old
// "compiled handler with no seeded grant falls through and dispatches" carve-out
// (handleExecute / makeLocalExecute) is gone for every handler that declares a
// scope; one that declares none receives no grant (B-2) and is dispatched with
// a serve bound that admits nothing. A resolved handler with no runnable body is 501
// unsupported_operation after both checks, never 404 at resolution (which leaked
// handler existence before check_permission).
//
// These drive DispatchLocalExecute — the entry-point in-process path, which skips
// envelope signature verification and supplies the caller cap as the L1 gate — so
// the dispatch ordering is exercised without the full signed-envelope machinery.
// (NewDispatcher leaves LocalIdentityHash zero, so loadValidatedGrant skips the
// signature check; the grant need only exist and decode.)

type grant813OKHandler struct{ ran bool }

func (h *grant813OKHandler) Handle(_ context.Context, req *handler.Request) (*handler.Response, error) {
	h.ran = true
	return &handler.Response{Status: 200, Result: req.Params}, nil
}
func (h *grant813OKHandler) Name() string { return "grant813-ok" }

func grant813WildcardCap(t *testing.T, cs store.ContentStore, idHash hash.Hash) entity.Entity {
	t.Helper()
	capData := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"*"}},
			Resources:  types.CapabilityScope{Include: []string{"*"}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
		}},
		Granter:   types.SingleSigGranter(idHash),
		Grantee:   idHash,
		CreatedAt: 1,
	}
	capEnt, err := capData.ToEntity()
	if err != nil {
		t.Fatalf("caller cap ToEntity: %v", err)
	}
	if _, err := cs.Put(capEnt); err != nil {
		t.Fatalf("put caller cap: %v", err)
	}
	return capEnt
}

func grant813Params(t *testing.T) entity.Entity {
	t.Helper()
	raw, err := ecf.Encode("x")
	if err != nil {
		t.Fatalf("encode params: %v", err)
	}
	e, err := entity.NewEntity("test/params", cbor.RawMessage(raw))
	if err != nil {
		t.Fatalf("params NewEntity: %v", err)
	}
	return e
}

// seedHandlerEntityOnly binds a system/handler entity at pattern WITHOUT a grant.
func seedHandlerEntityOnly(t *testing.T, cs store.ContentStore, li store.LocationIndex, pattern string) {
	t.Helper()
	hd := types.HandlerData{Interface: "system/handler/" + pattern}
	ent, err := hd.ToEntity()
	if err != nil {
		t.Fatalf("handler entity ToEntity: %v", err)
	}
	if _, err := cs.Put(ent); err != nil {
		t.Fatalf("put handler entity: %v", err)
	}
	if err := li.Set(pattern, ent.ContentHash); err != nil {
		t.Fatalf("bind handler entity: %v", err)
	}
}

// seedUnsignedGrant binds a wide (unsigned) grant at system/capability/grants/{pattern}.
func seedUnsignedGrant(t *testing.T, cs store.ContentStore, li store.LocationIndex, pattern string) {
	t.Helper()
	grantData := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"*"}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
			Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
		}},
		Granter: types.SingleSigGranter(hash.Hash{}),
	}
	ent, err := grantData.ToEntity()
	if err != nil {
		t.Fatalf("grant ToEntity: %v", err)
	}
	if _, err := cs.Put(ent); err != nil {
		t.Fatalf("put grant: %v", err)
	}
	if err := li.Set("system/capability/grants/"+pattern, ent.ContentHash); err != nil {
		t.Fatalf("bind grant: %v", err)
	}
}

// grant813ScopedHandler declares an internal_scope, so it is owed a grant.
type grant813ScopedHandler struct{ grant813OKHandler }

func (h *grant813ScopedHandler) Manifest() types.HandlerManifestData {
	return types.HandlerManifestData{Pattern: "test/scoped", Name: "grant813-scoped",
		Operations: map[string]types.HandlerOperationSpec{"noop": {}},
		InternalScope: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"app/*"}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
		}}}
}

// grant813CtxHandler records the context it was dispatched with.
type grant813CtxHandler struct{ hctx *handler.HandlerContext }

func (h *grant813CtxHandler) Handle(_ context.Context, req *handler.Request) (*handler.Response, error) {
	h.hctx = req.Context
	return &handler.Response{Status: 200, Result: req.Params}, nil
}
func (h *grant813CtxHandler) Name() string { return "grant813-ctx" }

func grant813Dispatch(t *testing.T, pattern string, h handler.Handler) *handler.Response {
	t.Helper()
	localKP, _ := crypto.Generate()
	localIdentity, _ := localKP.IdentityEntity()
	reg := handler.NewRegistry()
	reg.Register(pattern, h)
	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(localKP.PeerID()))
	seedHandlerEntityOnly(t, cs, li, pattern) // entity but no grant
	d := NewDispatcher(reg, cs, li, localKP, nil)
	if _, err := cs.Put(localIdentity); err != nil {
		t.Fatal(err)
	}
	resp, err := d.DispatchLocalExecute(context.Background(), LocalExecuteRequest{
		URI:              pattern,
		Operation:        "noop",
		Params:           grant813Params(t),
		CallerCapability: grant813WildcardCap(t, cs, localIdentity.ContentHash),
		Author:           localKP.PeerID(),
		AuthorHash:       localIdentity.ContentHash,
	})
	if err != nil {
		t.Fatalf("dispatch: %v", err)
	}
	return resp
}

// A compiled handler that declares a scope and whose own grant is absent is
// refused 403 permission_denied — not dispatched, and not the old undefined
// "missing" code or 500 missing_entity (0.8.3.13 §6.8). B-2 does not reach it:
// only a handler that declares no scope receives no grant.
func TestHandlerGrant_MissingGrant_PermissionDenied(t *testing.T) {
	h := &grant813ScopedHandler{}
	resp := grant813Dispatch(t, "test/scoped", h)
	if h.ran {
		t.Fatal("a handler that declares a scope ran despite a missing own grant (0.8.3.13)")
	}
	if resp.Status != 403 {
		t.Fatalf("status %d, want 403 for a missing handler grant (0.8.3.13 §6.8)", resp.Status)
	}
	ed, err := types.ErrorDataFromEntity(resp.Result)
	if err != nil {
		t.Fatalf("decode error data: %v", err)
	}
	if ed.Code != "permission_denied" {
		t.Fatalf("code %q, want permission_denied — never the caller's capability_denied, and never the old undefined \"missing\"", ed.Code)
	}
}

// Core post-0.8.3.25 B-2 (ruled 2026-10-13): a compiled handler that declares
// no scope receives no grant, is dispatched, and its serve bound admits
// nothing — non-nil and empty, never the nil that CheckCallerPathBounded reads
// as "no ceiling".
func TestHandlerGrant_NoScopeCompiledHandlerHasNoGrantAndAdmitsNothing(t *testing.T) {
	h := &grant813CtxHandler{}
	resp := grant813Dispatch(t, "test/noscope", h)
	if resp.Status != 200 || h.hctx == nil {
		t.Fatalf("a no-scope handler with no grant answered %d, want dispatched (B-2)", resp.Status)
	}
	if !h.hctx.HandlerGrant.ContentHash.IsZero() {
		t.Fatal("a no-scope handler was handed a grant")
	}
	if h.hctx.ServeBound == nil || len(h.hctx.ServeBound) != 0 {
		t.Fatalf("serve bound %#v, want empty and non-nil: an absent grant admits nothing", h.hctx.ServeBound)
	}
	if r := h.hctx.CheckCallerPath("get", "app/anything"); r == nil || r.Status != 403 {
		t.Fatal("a wildcard caller directed a no-grant handler at a path: its serve bound admitted it")
	}
}

// With its grant seeded (the production shape, via SeedHandlersFromRegistry which
// now seeds entity + grant), the same handler dispatches.
func TestHandlerGrant_SeededGrant_Dispatches(t *testing.T) {
	localKP, _ := crypto.Generate()
	localIdentity, _ := localKP.IdentityEntity()

	h := &grant813OKHandler{}
	reg := handler.NewRegistry()
	reg.Register("test/withgrant", h)

	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(localKP.PeerID()))
	if err := SeedHandlersFromRegistry(cs, li, reg); err != nil {
		t.Fatal(err)
	}

	d := NewDispatcher(reg, cs, li, localKP, nil)
	if _, err := cs.Put(localIdentity); err != nil {
		t.Fatal(err)
	}
	callerCap := grant813WildcardCap(t, cs, localIdentity.ContentHash)

	resp, err := d.DispatchLocalExecute(context.Background(), LocalExecuteRequest{
		URI:              "test/withgrant",
		Operation:        "noop",
		Params:           grant813Params(t),
		CallerCapability: callerCap,
		Author:           localKP.PeerID(),
		AuthorHash:       localIdentity.ContentHash,
	})
	if err != nil {
		t.Fatalf("dispatch: %v", err)
	}
	if resp.Status != 200 {
		t.Fatalf("status %d, want 200 (grant seeded, SeedHandlersFromRegistry)", resp.Status)
	}
	if !h.ran {
		t.Fatal("handler never ran with a seeded grant")
	}
}

// A resolved handler with neither a compiled impl nor an expression_path (a
// body-less handler) is 501 unsupported_operation, AFTER check_permission and the
// grant check — not 404 at resolution (which leaked handler existence before the
// caller was authorized).
func TestHandlerGrant_NoBody_501AfterChecks(t *testing.T) {
	localKP, _ := crypto.Generate()
	localIdentity, _ := localKP.IdentityEntity()

	reg := handler.NewRegistry() // deliberately NOT registering the pattern -> no compiled impl

	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(localKP.PeerID()))
	seedHandlerEntityOnly(t, cs, li, "test/nobody") // bound in the tree, but no body
	seedUnsignedGrant(t, cs, li, "test/nobody")     // grant present, so the 501 (not 403) is reached

	d := NewDispatcher(reg, cs, li, localKP, nil)
	if _, err := cs.Put(localIdentity); err != nil {
		t.Fatal(err)
	}
	callerCap := grant813WildcardCap(t, cs, localIdentity.ContentHash)

	resp, err := d.DispatchLocalExecute(context.Background(), LocalExecuteRequest{
		URI:              "test/nobody",
		Operation:        "noop",
		Params:           grant813Params(t),
		CallerCapability: callerCap,
		Author:           localKP.PeerID(),
		AuthorHash:       localIdentity.ContentHash,
	})
	if err != nil {
		t.Fatalf("dispatch: %v", err)
	}
	if resp.Status != 501 {
		t.Fatalf("status %d, want 501 unsupported_operation for a body-less handler (0.8.3.13), never 404 at resolution", resp.Status)
	}
	ed, err := types.ErrorDataFromEntity(resp.Result)
	if err != nil {
		t.Fatalf("decode error data: %v", err)
	}
	if ed.Code != "unsupported_operation" {
		t.Fatalf("code %q, want unsupported_operation", ed.Code)
	}
}
