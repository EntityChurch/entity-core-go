package handlers

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestUnregisterAtANonHandlerPathUnbindsNothing pins 0.8.3.26 §6.2
// `unregister` (arch revision 15 ruling 4, K-37): a path that holds no
// system/handler entity answers 404 not_registered and nothing is unbound.
// The cases that matter are a revocation marker and a policy entry:
// unregister must never be a way to remove either.
func TestUnregisterAtANonHandlerPathUnbindsNothing(t *testing.T) {
	kp, _ := crypto.Generate()
	identity, _ := kp.IdentityEntity()
	h := NewHandler()
	h.SetupAuthority(kp, identity)
	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))

	marker, err := types.CapabilityTokenData{Grants: []types.GrantEntry{}}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	entry, err := types.CapabilityPolicyEntryData{PeerPattern: "default", Grants: []types.GrantEntry{}}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	for path, ent := range map[string]entity.Entity{
		"system/capability/revocations/00aa": marker,
		"system/capability/policy/default":   entry,
	} {
		if _, err := cs.Put(ent); err != nil {
			t.Fatal(err)
		}
		if err := li.Set(path, ent.ContentHash); err != nil {
			t.Fatal(err)
		}
		hctx := &handler.HandlerContext{
			Store:         cs,
			LocationIndex: li,
			LocalPeerID:   kp.PeerID(),
			Resource:      &types.ResourceTarget{Targets: []string{"system/handler/" + path}},
		}
		resp, err := h.Handle(context.Background(), &handler.Request{Operation: "unregister", Context: hctx})
		if err != nil {
			t.Fatal(err)
		}
		var ed types.ErrorData
		if resp.Status != 404 || ecf.Decode(resp.Result.Data, &ed) != nil || ed.Code != "not_registered" {
			t.Fatalf("unregister at %s: %d %q, want 404 not_registered", path, resp.Status, ed.Code)
		}
		if got, ok := li.Get(path); !ok || got != ent.ContentHash {
			t.Fatalf("unregister at %s unbound it", path)
		}
	}
}
