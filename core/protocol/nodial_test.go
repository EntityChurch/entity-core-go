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

// TestDialOnly_EverySubRequestInheritsTheMark is the dial-only option's
// inheritance in the dispatcher (go's SDK feature; core/handler's package
// doc): an SDK caller's dispatch started under a marked ctx reaches a local
// handler, whose sub-dispatch reaches a second local handler, whose
// sub-dispatch leaves the peer. The outbound layer receives the mark on ctx at
// the remote leg, two sub-requests down, though each handler passes
// context.Background(). Unmarked, it does not; a handler may add the mark to
// its sub-request (WithOpenConnectionOnly), and none removes it.
// Mutation: compute the closure's openOnly from its ctx alone → "root marked"
// red at the remote leg.
func TestDialOnly_EverySubRequestInheritsTheMark(t *testing.T) {
	for _, tc := range []struct {
		name     string
		root     bool
		addAtTop bool
		want     bool
	}{
		{"root marked", true, false, true},
		{"control: root unmarked", false, false, false},
		{"a handler adds the mark", false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kp, _ := crypto.Generate()
			remote, _ := crypto.Generate()
			target := "entity://" + string(remote.PeerID()) + "/system/tree"

			reg := handler.NewRegistry()
			reg.Register("system/test/top", &fnHandler{name: "top", fn: func(ctx context.Context, req *handler.Request) (*handler.Response, error) {
				var opts []handler.ExecuteOption
				if tc.addAtTop {
					opts = append(opts, handler.WithOpenConnectionOnly())
				}
				return req.Context.Execute(context.Background(), "system/test/middle", "get", entity.Entity{}, opts...)
			}})
			reg.Register("system/test/middle", &fnHandler{name: "middle", fn: func(ctx context.Context, req *handler.Request) (*handler.Response, error) {
				if req.Context.OpenConnectionOnly() != tc.want || handler.OpenConnectionOnlyFrom(ctx) != tc.want {
					t.Errorf("middle's context: OpenConnectionOnly %v, its ctx %v, want %v", req.Context.OpenConnectionOnly(), handler.OpenConnectionOnlyFrom(ctx), tc.want)
				}
				return req.Context.Execute(context.Background(), target, "get", entity.Entity{})
			}})
			cs := store.NewMemoryContentStore()
			li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
			if err := SeedHandlersFromRegistry(cs, li, reg); err != nil {
				t.Fatal(err)
			}
			callerCap := seedGrantWithPeers(t, kp, cs, li, []string{"get"}, []string{"*"}, "system/test/top")
			seedGrantWithPeers(t, kp, cs, li, []string{"get"}, []string{"*"}, "system/test/middle")
			seedGrantWithPeers(t, kp, cs, li, []string{"get"}, []string{"*"}, "system/tree")
			d := NewDispatcher(reg, cs, li, kp, nil)
			reached, marked := false, false
			d.RemoteExecute = func(ctx context.Context, uri, op string, params entity.Entity, resource *types.ResourceTarget, async ...*AsyncDelivery) (*handler.Response, error) {
				reached, marked = true, handler.OpenConnectionOnlyFrom(ctx)
				return &handler.Response{Status: 200}, nil
			}

			ctx := context.Background()
			if tc.root {
				ctx = handler.ContextOpenConnectionOnly(ctx)
			}
			resp, err := d.DispatchLocalExecute(ctx, LocalExecuteRequest{
				URI: "system/test/top", Operation: "get", Params: entity.Entity{}, CallerCapability: callerCap,
			})
			if err != nil {
				t.Fatal(err)
			}
			if !reached {
				t.Fatalf("the remote leg was not reached: %d", resp.Status)
			}
			if marked != tc.want {
				t.Fatalf("the remote leg's ctx: dial-only %v, want %v", marked, tc.want)
			}
		})
	}
}
