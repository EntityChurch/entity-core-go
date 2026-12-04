package subscription

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// A subscribe that serves no principal — A-67 Amendment 3 §15.6 (arch
// ROUTING-2026-11-22-a, A-S21-1/2). Two cases, and neither stores a record to
// re-arm. The peer's own subscription (a lifecycle subscription its own code
// makes) is the peer's own act: armed for the process, re-made by its owner
// at start, never re-armed from a stored record, because a record carries no
// capability to re-decide from. A subscribe that serves no principal and is
// not the peer's own act refuses 403 and stores nothing (H-13). go answered
// 500 internal_error to both.

// subscribeNoPrincipal drives HandleSubscribe with no caller capability, as
// origin says.
func (r *leanRig) subscribeNoPrincipal(t *testing.T, pattern string, origin handler.DispatchOrigin) *handler.Response {
	t.Helper()
	const deliverURI = "system/inbox/n"
	token := makeDeliveryToken(t, r.kp, r.identity, deliverURI, "receive")
	params, _ := types.SubscriptionRequestData{
		DeliverTo:    types.DeliverySpec{URI: deliverURI, Operation: "receive"},
		DeliverToken: token.ContentHash,
	}.ToEntity()
	r.engine.store.Put(r.identity)
	r.engine.store.Put(token)
	hctx := &handler.HandlerContext{
		AuthorHash: r.identity.ContentHash, LocalPeerID: r.kp.PeerID(),
		Store: r.engine.store, LocationIndex: r.engine.locationIndex,
		Resource: &types.ResourceTarget{Targets: []string{pattern}},
		Included: map[hash.Hash]entity.Entity{token.ContentHash: token, r.identity.ContentHash: r.identity},
		Origin:   origin,
	}
	resp, err := r.engine.HandleSubscribe(context.Background(), &handler.Request{
		Path: "system/subscription", Operation: "subscribe", Params: params, Context: hctx})
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func registered(r *leanRig) int {
	r.engine.mu.RLock()
	defer r.engine.mu.RUnlock()
	return len(r.engine.subscriptions)
}

func TestNoPrincipal_ASubscribeThatIsNotThePeersOwnActRefuses403AndStoresNothing(t *testing.T) {
	r := newLeanRig(t)
	resp := r.subscribeNoPrincipal(t, "local/data/*", handler.OriginRequest)
	if resp.Status != 403 {
		t.Fatalf("status %d, want 403 (H-13): a 500 is neither case", resp.Status)
	}
	if code := errorCodeOf(t, resp); code != "capability_denied" {
		t.Errorf("code %q, want capability_denied", code)
	}
	if n := len(r.engine.locationIndex.List("system/subscription/")); n != 0 {
		t.Errorf("%d subscriptions bound", n)
	}
	if n := registered(r); n != 0 {
		t.Errorf("%d subscriptions armed", n)
	}
}

func TestNoPrincipal_ThePeersOwnSubscriptionIsArmedForTheProcessAndStoresNoRecord(t *testing.T) {
	r := newLeanRig(t)
	resp := r.subscribeNoPrincipal(t, "local/data/*", handler.OriginPeer)
	if resp.Status != 200 {
		t.Fatalf("status %d (%s), want 200: the peer's own act", resp.Status, errorCodeOf(t, resp))
	}
	if n := registered(r); n != 1 {
		t.Fatalf("%d subscriptions armed, want 1", n)
	}
	// No record to re-arm.
	if n := len(r.engine.locationIndex.List("system/subscription/")); n != 0 {
		t.Errorf("%d subscription records bound: a record carries no capability to re-decide from", n)
	}
	// Armed: it delivers, with no capability whose liveness could end it.
	r.change("local/data/a")
	r.change("local/data/b")
	if n := len(r.notifications(t)); n != 2 {
		t.Fatalf("%d notifications delivered, want 2", n)
	}
	// It carries no capability, so it discloses at `event` (A-S21-2).
	for _, n := range r.notifications(t) {
		if !n.Hash.IsZero() || n.URI != "" {
			t.Errorf("a peer-own lifecycle notification carried a hash")
		}
	}

	// A restart re-arms nothing: the owner re-makes it.
	fresh := NewEngine(r.engine.store, r.engine.locationIndex, nil)
	fresh.Load(r.kp.PeerID())
	fresh.mu.RLock()
	n := len(fresh.subscriptions)
	fresh.mu.RUnlock()
	if n != 0 {
		t.Errorf("a loading engine armed %d subscriptions; the peer's own is never re-armed from a record", n)
	}
}

func TestNoPrincipal_ThePeersOwnSubscriptionIsEndedByThePeerOnly(t *testing.T) {
	r := newLeanRig(t)
	resp := r.subscribeNoPrincipal(t, "local/data/*", handler.OriginPeer)
	if resp.Status != 200 {
		t.Fatalf("subscribe: %d", resp.Status)
	}
	id := subscriptionIDOf(t, resp)
	unsub := func(hctx *handler.HandlerContext) uint {
		t.Helper()
		params, _ := types.SubscriptionCancelData{SubscriptionID: id}.ToEntity()
		out, err := r.engine.HandleUnsubscribe(context.Background(), &handler.Request{
			Path: "system/subscription", Operation: "unsubscribe", Params: params, Context: hctx})
		if err != nil {
			t.Fatal(err)
		}
		return out.Status
	}
	base := handler.HandlerContext{
		AuthorHash: r.identity.ContentHash, LocalPeerID: r.kp.PeerID(),
		Store: r.engine.store, LocationIndex: r.engine.locationIndex,
	}
	// A caller's request, even one signed by the peer's own identity, is
	// not the peer's own act.
	caller := base
	caller.Origin = handler.OriginRequest
	caller.CallerCapability = MintSubscriberCap(t, nil, nil, r.identity.ContentHash, []string{"local/data/*"}, "get")
	if st := unsub(&caller); st == 200 {
		t.Fatal("a caller's unsubscribe ended the peer's own subscription")
	}
	if n := registered(r); n != 1 {
		t.Fatalf("%d armed after a refused unsubscribe, want 1", n)
	}
	own := base
	own.Origin = handler.OriginPeer
	if st := unsub(&own); st != 200 {
		t.Fatalf("the peer's own unsubscribe: %d, want 200", st)
	}
	if n := registered(r); n != 0 {
		t.Fatalf("%d armed after the peer's own unsubscribe, want 0", n)
	}
}

func errorCodeOf(t *testing.T, resp *handler.Response) string {
	t.Helper()
	if len(resp.Result.Data) == 0 {
		return ""
	}
	d, err := types.ErrorDataFromEntity(resp.Result)
	if err != nil {
		return ""
	}
	return d.Code
}

func subscriptionIDOf(t *testing.T, resp *handler.Response) string {
	t.Helper()
	var m struct {
		SubscriptionID string `cbor:"subscription_id"`
	}
	if err := ecf.Decode(resp.Result.Data, &m); err != nil || m.SubscriptionID == "" {
		t.Fatalf("no subscription_id in the result: %v", err)
	}
	return m.SubscriptionID
}
