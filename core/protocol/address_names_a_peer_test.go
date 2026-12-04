package protocol

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// post-0.8.3.30 D §4, the first row (F195): an internal sub-dispatch at
// entity://X/… where X is not a peer_id is 400 invalid_path and nothing is
// dispatched — not outbound, and not locally as if X were this peer. The
// handler grant is peers:["*"], the widest, so a refusal is the address and
// not Dimension 4. Control: the same sub-dispatch at the local peer's own uri
// is dispatched.
func TestSubdispatchToAnAuthorityThatIsNoPeerIsRefused(t *testing.T) {
	for _, tc := range []struct {
		name       string
		authority  func(local crypto.PeerID) string
		wantStatus uint
		wantLocal  bool
	}{
		{"not a peer_id", func(crypto.PeerID) string { return "X" }, 400, false},
		{"base58 but too short", func(crypto.PeerID) string { return "2KBa1Rw" }, 400, false},
		{"control: the local peer", func(l crypto.PeerID) string { return string(l) }, 200, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kp, _ := crypto.Generate()
			target := "entity://" + tc.authority(kp.PeerID()) + "/system/test/target"

			localReached := false
			reg := handler.NewRegistry()
			reg.Register("system/test/relay", &fnHandler{name: "relay", fn: func(ctx context.Context, req *handler.Request) (*handler.Response, error) {
				return req.Context.Execute(ctx, target, "get", entity.Entity{})
			}})
			reg.Register("system/test/target", &fnHandler{name: "target", fn: func(ctx context.Context, req *handler.Request) (*handler.Response, error) {
				localReached = true
				return &handler.Response{Status: 200}, nil
			}})
			cs := store.NewMemoryContentStore()
			li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
			if err := SeedHandlersFromRegistry(cs, li, reg); err != nil {
				t.Fatal(err)
			}
			callerCap := seedGrantWithPeers(t, kp, cs, li, []string{"get"}, []string{"*"}, "system/test/relay")
			seedGrantWithPeers(t, kp, cs, li, []string{"get"}, []string{"*"}, "system/test/target")
			d := NewDispatcher(reg, cs, li, kp, nil)
			remoteReached := false
			d.RemoteExecute = func(ctx context.Context, uri, op string, params entity.Entity, resource *types.ResourceTarget, async ...*AsyncDelivery) (*handler.Response, error) {
				remoteReached = true
				return &handler.Response{Status: 200}, nil
			}

			resp, err := d.DispatchLocalExecute(context.Background(), LocalExecuteRequest{
				URI: "system/test/relay", Operation: "get", Params: entity.Entity{}, CallerCapability: callerCap,
			})
			if err != nil {
				t.Fatalf("dispatch: %v", err)
			}
			if resp.Status != tc.wantStatus {
				t.Fatalf("sub-dispatch at %s: status %d, want %d", target, resp.Status, tc.wantStatus)
			}
			if remoteReached {
				t.Fatalf("sub-dispatch at %s left the peer", target)
			}
			if localReached != tc.wantLocal {
				t.Fatalf("sub-dispatch at %s: dispatched locally = %v, want %v", target, localReached, tc.wantLocal)
			}
		})
	}
}
