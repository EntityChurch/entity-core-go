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

// TestDialOnly_IsReadBeforeTheOutboundGate — SDK-OPEN-ONLY-8 (open-only draft
// Amendment 2; KEPT §3r.2, the retired REV-PULL-OPEN-ONLY-FIRST at the dispatcher; arch
// -11-p §1.2): a handler whose grant does not reach the remote sub-dispatches
// to it under the dial-only option with no session open → 503
// no_open_connection, and the outbound layer sees nothing. The gate is not
// consulted for a send that cannot be made. Controls: with a session open, the
// gate judges and refuses (403 capability_denied, nothing sent); without the
// option, the same 403 (REV-PULL-OWN-GATE). Mutation: check the option after
// the gate → the first row answers 403.
func TestDialOnly_IsReadBeforeTheOutboundGate(t *testing.T) {
	for _, tc := range []struct {
		name     string
		openOnly bool
		session  bool
		status   uint
		code     string
	}{
		{"open-only, no session", true, false, 503, handler.CodeNoOpenConnection},
		{"control: open-only, a session open", true, true, 403, "capability_denied"},
		{"control: no option", false, false, 403, "capability_denied"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kp, _ := crypto.Generate()
			remote, _ := crypto.Generate()
			elsewhere, _ := crypto.Generate()
			target := "entity://" + string(remote.PeerID()) + "/system/tree"

			reg := handler.NewRegistry()
			reg.Register("system/test/top", &fnHandler{name: "top", fn: func(ctx context.Context, req *handler.Request) (*handler.Response, error) {
				return req.Context.Execute(ctx, target, "get", entity.Entity{})
			}})
			cs := store.NewMemoryContentStore()
			li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
			if err := SeedHandlersFromRegistry(cs, li, reg); err != nil {
				t.Fatal(err)
			}
			callerCap := seedGrantWithPeers(t, kp, cs, li, []string{"get"}, []string{"*"}, "system/test/top")
			// top's own grant names another peer only: it does not reach remote.
			seedGrantWithPeers(t, kp, cs, li, []string{"get"}, []string{string(elsewhere.PeerID())}, "system/test/top")
			d := NewDispatcher(reg, cs, li, kp, nil)
			sent := false
			d.RemoteExecute = func(ctx context.Context, uri, op string, params entity.Entity, resource *types.ResourceTarget, async ...*AsyncDelivery) (*handler.Response, error) {
				sent = true
				return &handler.Response{Status: 200}, nil
			}
			d.OpenSession = func(_ context.Context, id crypto.PeerID) bool { return tc.session && id == remote.PeerID() }

			ctx := context.Background()
			if tc.openOnly {
				ctx = handler.ContextOpenConnectionOnly(ctx)
			}
			resp, err := d.DispatchLocalExecute(ctx, LocalExecuteRequest{
				URI: "system/test/top", Operation: "get", Params: entity.Entity{}, CallerCapability: callerCap,
			})
			if err != nil {
				t.Fatal(err)
			}
			ed, _ := types.ErrorDataFromEntity(resp.Result)
			if resp.Status != tc.status || ed.Code != tc.code {
				t.Fatalf("answered %d %s; want %d %s", resp.Status, ed.Code, tc.status, tc.code)
			}
			if sent {
				t.Fatal("the outbound layer was reached")
			}
		})
	}
}

// TestDialOnly_OwnCodeIsReadBeforeTheOutboundGate — the same order on the
// own-code road (OwnCodeRemoteExecute), whose gate is the handler's grant.
func TestDialOnly_OwnCodeIsReadBeforeTheOutboundGate(t *testing.T) {
	kp, _ := crypto.Generate()
	remote, _ := crypto.Generate()
	elsewhere, _ := crypto.Generate()
	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
	seedGrantWithPeers(t, kp, cs, li, []string{"get"}, []string{string(elsewhere.PeerID())}, "system/test/own")
	d := NewDispatcher(handler.NewRegistry(), cs, li, kp, nil)
	sent := false
	d.RemoteExecute = func(context.Context, string, string, entity.Entity, *types.ResourceTarget, ...*AsyncDelivery) (*handler.Response, error) {
		sent = true
		return &handler.Response{Status: 200}, nil
	}
	d.OpenSession = func(context.Context, crypto.PeerID) bool { return false }
	target := "entity://" + string(remote.PeerID()) + "/system/tree"
	for _, openOnly := range []bool{true, false} {
		ctx := context.Background()
		want := uint(403)
		if openOnly {
			ctx, want = handler.ContextOpenConnectionOnly(ctx), 503
		}
		resp, err := d.OwnCodeRemoteExecute(ctx, "system/test/own", target, "get", entity.Entity{}, nil, entity.Entity{}, nil)
		if err != nil || resp.Status != want {
			t.Fatalf("open-only=%v: %v %d; want %d", openOnly, err, resp.Status, want)
		}
	}
	if sent {
		t.Fatal("the outbound layer was reached")
	}
}
