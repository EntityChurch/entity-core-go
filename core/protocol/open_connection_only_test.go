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

// TestOpenConnectionOnly_EverySubRequestInheritsTheMark is core -I I1's
// inheritance, in process (the dispatcher half of row I-1): a root started
// marked reaches a local handler, whose sub-dispatch reaches a second local
// handler, whose sub-dispatch leaves the peer. The outbound layer receives the
// mark on ctx at the remote leg, two sub-requests down, even though each
// handler passes context.Background(). Unmarked, it does not; a handler may
// add the mark to its sub-request (WithOpenConnectionOnly), and none removes
// it.
func TestOpenConnectionOnly_EverySubRequestInheritsTheMark(t *testing.T) {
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
				if req.Context.OpenConnectionOnly != tc.want {
					t.Errorf("middle's context: OpenConnectionOnly %v, want %v", req.Context.OpenConnectionOnly, tc.want)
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

			resp, err := d.DispatchLocalExecute(context.Background(), LocalExecuteRequest{
				URI: "system/test/top", Operation: "get", Params: entity.Entity{}, CallerCapability: callerCap,
				OpenConnectionOnly: tc.root,
			})
			if err != nil {
				t.Fatal(err)
			}
			if !reached {
				t.Fatalf("the remote leg was not reached: %d", resp.Status)
			}
			if marked != tc.want {
				t.Fatalf("the remote leg's ctx: open_connection_only %v, want %v (core -I I1)", marked, tc.want)
			}
		})
	}
}
