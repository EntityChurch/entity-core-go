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
// (handleExecute / makeLocalExecute) is gone: §6.9 seeds a grant for every
// handler at init. A resolved handler with no runnable body is 501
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

// A compiled handler whose own grant is absent is refused 403 permission_denied —
// not dispatched (the removed fall-through), and not the old undefined "missing"
// code or 500 missing_entity.
func TestHandlerGrant_MissingGrant_PermissionDenied(t *testing.T) {
	localKP, _ := crypto.Generate()
	localIdentity, _ := localKP.IdentityEntity()

	h := &grant813OKHandler{}
	reg := handler.NewRegistry()
	reg.Register("test/nogrant", h)

	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(localKP.PeerID()))
	seedHandlerEntityOnly(t, cs, li, "test/nogrant") // entity but no grant

	d := NewDispatcher(reg, cs, li, localKP, nil)
	if _, err := cs.Put(localIdentity); err != nil {
		t.Fatal(err)
	}
	callerCap := grant813WildcardCap(t, cs, localIdentity.ContentHash)

	resp, err := d.DispatchLocalExecute(context.Background(), LocalExecuteRequest{
		URI:              "test/nogrant",
		Operation:        "noop",
		Params:           grant813Params(t),
		CallerCapability: callerCap,
		Author:           localKP.PeerID(),
		AuthorHash:       localIdentity.ContentHash,
	})
	if err != nil {
		t.Fatalf("dispatch: %v", err)
	}
	if h.ran {
		t.Fatal("handler ran despite a missing own grant — the compiled fall-through was not removed (0.8.3.13)")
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
