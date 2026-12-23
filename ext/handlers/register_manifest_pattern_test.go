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

// TestF4ManifestPatternDiffersByBytes pins -41-C F4 (DRAFT 2): a present
// manifest.pattern that differs from the resource's {pattern} by byte
// inequality is 400 manifest_pattern_mismatch, and nothing is installed. A
// present "" differs. Before, the typed decode read "" as absent and installed
// at the resource. Absent, and null (§1.3), still derive.
func TestF4ManifestPatternDiffersByBytes(t *testing.T) {
	kp, _ := crypto.Generate()
	identity, _ := kp.IdentityEntity()
	h := NewHandler()
	h.SetupAuthority(kp, identity)
	cs := store.NewMemoryContentStore()
	if _, err := cs.Put(identity); err != nil {
		t.Fatal(err)
	}
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))

	register := func(path string, pattern any, set bool) (uint, string) {
		t.Helper()
		raw, err := ecf.Encode(types.RegisterRequestData{RequestedScope: []types.GrantEntry{}, Manifest: types.HandlerManifestData{
			Operations: map[string]types.HandlerOperationSpec{"go": {InputType: "primitive/any", OutputType: "primitive/any"}},
		}})
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := cbor.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		if set {
			man := m["manifest"].(map[any]any)
			man["pattern"] = pattern
		}
		if raw, err = ecf.Encode(m); err != nil {
			t.Fatal(err)
		}
		ent, err := entity.NewEntity(types.TypeHandlerRegisterReq, cbor.RawMessage(raw))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := h.Handle(context.Background(), &handler.Request{Operation: "register", Params: ent,
			Context: &handler.HandlerContext{Origin: handler.OriginPeer, // the peer's own registration, an explicit state (-F F17)
				Store: cs, LocationIndex: li, LocalPeerID: kp.PeerID(),
				Resource: &types.ResourceTarget{Targets: []string{"system/handler/" + path}}}})
		if err != nil {
			t.Fatal(err)
		}
		var e types.ErrorData
		_ = ecf.Decode(resp.Result.Data, &e)
		return resp.Status, e.Code
	}

	if st, code := register("app/f4empty", "", true); st != 400 || code != "manifest_pattern_mismatch" {
		t.Fatalf("manifest.pattern \"\" → %d %q, want 400 manifest_pattern_mismatch", st, code)
	}
	if _, ok := li.Get("system/handler/app/f4empty"); ok {
		t.Fatal("a refused register installed a handler")
	}
	if st, code := register("app/f4other", "system/tree", true); st != 400 || code != "manifest_pattern_mismatch" {
		t.Fatalf("manifest.pattern of another handler → %d %q, want 400 manifest_pattern_mismatch", st, code)
	}
	for name, tc := range map[string]struct {
		v   any
		set bool
	}{"absent": {nil, false}, "null": {nil, true}, "equal": {"app/f4same", true}} {
		path := "app/f4same"
		if name != "equal" {
			path = "app/f4" + name
		}
		if st, code := register(path, tc.v, tc.set); st != 200 {
			t.Fatalf("manifest.pattern %s → %d %q, want 200", name, st, code)
		}
	}
}
