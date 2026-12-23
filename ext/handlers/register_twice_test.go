package handlers

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestRegisterOverAnExistingHandlerIsPathExists: a second register at a pattern
// that already holds a handler is refused 409 path_exists — the code §3.3's 409
// row enumerates for exactly this condition — not the bare `conflict` default
// X-10 names for a 409 with no more specific code. Mutation witness: restoring
// `conflict` at handleRegister's clobber guard reddens this.
func TestRegisterOverAnExistingHandlerIsPathExists(t *testing.T) {
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	identity, err := kp.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler()
	h.SetupAuthority(kp, identity)
	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))

	const pattern = "app/register-twice"
	reqEnt, err := types.RegisterRequestData{Manifest: types.HandlerManifestData{
		Pattern: pattern,
		Name:    pattern,
		Operations: map[string]types.HandlerOperationSpec{
			"go": {InputType: "primitive/any", OutputType: "primitive/any"},
		},
	}}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	register := func() *handler.Response {
		t.Helper()
		resp, err := h.Handle(context.Background(), &handler.Request{
			Operation: "register",
			Params:    reqEnt,
			Context: &handler.HandlerContext{Origin: handler.OriginPeer, // the peer's own registration, an explicit state (-F F17)

				Store:         cs,
				LocationIndex: li,
				LocalPeerID:   kp.PeerID(),
				Resource:      &types.ResourceTarget{Targets: []string{"system/handler/" + pattern}},
			},
		})
		if err != nil {
			t.Fatalf("register: %v", err)
		}
		return resp
	}
	if first := register(); first.Status != 200 {
		t.Fatalf("first register: status %d, want 200", first.Status)
	}
	second := register()
	if second.Status != 409 {
		t.Fatalf("second register: status %d, want 409", second.Status)
	}
	var e types.ErrorData
	if err := ecf.Decode(second.Result.Data, &e); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	if e.Code != "path_exists" {
		t.Fatalf("second register: code %q, want path_exists (§3.3 409 row)", e.Code)
	}
}
