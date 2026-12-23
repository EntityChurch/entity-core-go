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

// register and unregister read the install path as
// effective_targets(resource, local)[0], canonicalized (core §6.2). Every
// spelling of a local path installs the same handler; a foreign path and a
// single pattern target are 400 malformed_resource. Red before 2026-11-03:
// the entity:// spelling was refused, a foreign peer's path read as local,
// and a pattern target was read as a wildcard handler pattern (keystone
// ROUTING-2026-11-03-a §2 found the first two at its five peers; go's own
// register_pattern_target_malformed_resource row found the third here).
func TestRegisterReadsTheInstallPathCanonically(t *testing.T) {
	kp, _ := crypto.Generate()
	identity, _ := kp.IdentityEntity()
	other, _ := crypto.Generate()
	h := NewHandler()
	h.SetupAuthority(kp, identity)
	cs := store.NewMemoryContentStore()
	if _, err := cs.Put(identity); err != nil {
		t.Fatal(err)
	}
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
	local := string(kp.PeerID())

	call := func(op, target string) (uint, string) {
		t.Helper()
		params := types.RegisterRequestData{RequestedScope: []types.GrantEntry{}, Manifest: types.HandlerManifestData{
			Operations: map[string]types.HandlerOperationSpec{"go": {InputType: "primitive/any", OutputType: "primitive/any"}},
		}}
		ent, err := params.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		req := &handler.Request{Operation: op, Params: ent}
		if op == "unregister" {
			req = &handler.Request{Operation: op}
		}
		req.Context = &handler.HandlerContext{Origin: handler.OriginPeer, // the peer's own registration, an explicit state (-F F17)
			Store: cs, LocationIndex: li, LocalPeerID: kp.PeerID(),
			Resource: &types.ResourceTarget{Targets: []string{target}}}
		resp, err := h.Handle(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.Status == 200 {
			return 200, ""
		}
		var e types.ErrorData
		_ = ecf.Decode(resp.Result.Data, &e)
		return resp.Status, e.Code
	}

	for _, target := range []string{
		"system/handler/app/canon",
		"/" + local + "/system/handler/app/canon",
		"entity://" + local + "/system/handler/app/canon",
	} {
		if st, code := call("register", target); st != 200 {
			t.Fatalf("register at %s → %d %q, want 200", target, st, code)
		}
		if _, ok := li.Get("system/handler/app/canon"); !ok {
			t.Fatalf("register at %s installed nothing at system/handler/app/canon", target)
		}
		if st, code := call("unregister", target); st != 200 {
			t.Fatalf("unregister at %s → %d %q, want 200", target, st, code)
		}
	}
	for _, op := range []string{"register", "unregister"} {
		if st, code := call(op, "/"+string(other.PeerID())+"/system/handler/app/canon"); st != 400 || code != "malformed_resource" {
			t.Fatalf("%s at a foreign peer's path → %d %q, want 400 malformed_resource", op, st, code)
		}
		if st, code := call(op, "system/handler/app/*"); st != 400 || code != "malformed_resource" {
			t.Fatalf("%s at a pattern → %d %q, want 400 malformed_resource", op, st, code)
		}
	}
	if _, ok := li.Get("system/handler/app/canon"); ok {
		t.Fatal("a refused register installed a handler")
	}
}
