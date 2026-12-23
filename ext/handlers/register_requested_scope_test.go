package handlers

import (
	"context"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestRegisterReadsAPresentEmptyRequestedScope pins §6.2 step 3 ("requested_scope
// if present", stated without truthiness, 0.8.3.29) with -41-A Z6: a present
// requested_scope: [] asks for nothing, so the grant carries no entry even when
// the manifest declares an internal_scope. Only an absent requested_scope falls
// back to internal_scope. Until 2026-11-30 go read len()==0 as absent and
// granted the internal_scope. The typed request drops [] (omitempty), so the
// params are written from a raw map.
func TestRegisterReadsAPresentEmptyRequestedScope(t *testing.T) {
	kp, _ := crypto.Generate()
	identity, _ := kp.IdentityEntity()
	h := NewHandler()
	h.SetupAuthority(kp, identity)
	cs := store.NewMemoryContentStore()
	if _, err := cs.Put(identity); err != nil {
		t.Fatal(err)
	}
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
	internal := []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"app/*"}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
	}}

	register := func(name string, set map[string]any) []types.GrantEntry {
		t.Helper()
		base, err := ecf.Encode(types.RegisterRequestData{Manifest: types.HandlerManifestData{
			Operations:    map[string]types.HandlerOperationSpec{"go": {InputType: "primitive/any", OutputType: "primitive/any"}},
			InternalScope: internal,
		}})
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := ecf.Decode(base, &m); err != nil {
			t.Fatal(err)
		}
		for k, v := range set {
			m[k] = v
		}
		data, err := ecf.Encode(m)
		if err != nil {
			t.Fatal(err)
		}
		params, err := entity.NewEntity(types.TypeHandlerRegisterReq, cbor.RawMessage(data))
		if err != nil {
			t.Fatal(err)
		}
		pattern := "app/" + name
		resp, err := h.Handle(context.Background(), &handler.Request{Operation: "register", Params: params,
			Context: &handler.HandlerContext{Origin: handler.OriginPeer, // the peer's own registration, an explicit state (-F F17)
				Store: cs, LocationIndex: li, LocalPeerID: kp.PeerID(),
				Resource: &types.ResourceTarget{Targets: []string{"system/handler/" + pattern}}}})
		if err != nil {
			t.Fatal(err)
		}
		if resp.Status != 200 {
			t.Fatalf("register %s: %d, want 200", name, resp.Status)
		}
		gh, ok := li.Get("system/capability/grants/" + pattern)
		if !ok {
			t.Fatalf("register %s stored no grant", name)
		}
		ge, ok := cs.Get(gh)
		if !ok {
			t.Fatalf("register %s: grant entity missing", name)
		}
		gd, err := types.CapabilityTokenDataFromEntity(ge)
		if err != nil {
			t.Fatal(err)
		}
		return gd.Grants
	}

	if g := register("absent", nil); len(g) != 1 {
		t.Fatalf("control: an absent requested_scope granted %d entries, want internal_scope's 1", len(g))
	}
	if g := register("empty", map[string]any{"requested_scope": []any{}}); len(g) != 0 {
		t.Fatalf("a present requested_scope: [] granted %d entries, want 0 (§6.2 step 3, -41-A Z6)", len(g))
	}
}
