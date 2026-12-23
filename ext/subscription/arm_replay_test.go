package subscription

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestARMReplay1_ARecordARenewalReplacedOrUnsubscribeConsumedIsNotReArmed is
// ARM-REPLAY-1 at SUBSCRIPTION (binding-admission §24.1: a proof ends with its
// record), at the proof Engine.Load consults on a restart (subscribeWrote). A
// subscription's record, replaced by a renewal with other limits, put back,
// is not the record subscribe wrote; nor is the renewed record put back after
// unsubscribe consumed it. Controls: each record, while it is the one
// subscribe last wrote, is.
//
// Red before: Load re-decided a record from its capability alone and read no
// proof, so after a restart a put-back record re-armed with its old limits,
// or after its unsubscribe. Mutation: make subscribeWrote skip
// handler.RecordWritten → red.
func TestARMReplay1_ARecordARenewalReplacedOrUnsubscribeConsumedIsNotReArmed(t *testing.T) {
	engine, kp, identity := setupTestEngine(t)
	deliverURI := "system/inbox/replay"
	token, included := makeDeliveryToken(t, kp, identity, deliverURI, "receive")
	cs := store.NewMemoryContentStore()
	li := store.NewMemoryLocationIndex()
	hctx := func() *handler.HandlerContext {
		return &handler.HandlerContext{
			AuthorHash:        identity.ContentHash,
			LocalPeerID:       kp.PeerID(),
			LocalIdentityHash: identity.ContentHash,
			Store:             cs,
			LocationIndex:     li,
			Resource:          &types.ResourceTarget{Targets: []string{"local/data/*"}},
			CallerCapability:  MintSubscriberCap(t, nil, nil, hash.Hash{}, []string{"local/data/*"}),
			Included:          included,
		}
	}
	subscribe := func(maxEvents uint64) {
		t.Helper()
		params, err := types.SubscriptionRequestData{
			DeliverTo:    types.DeliverySpec{URI: deliverURI, Operation: "receive"},
			DeliverToken: token.ContentHash,
			Limits:       &types.SubscriptionLimitsData{MaxEvents: &maxEvents},
		}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		resp, err := engine.HandleSubscribe(context.Background(), &handler.Request{Path: "system/subscription", Operation: "subscribe", Params: params, Context: hctx()})
		if err != nil || resp.Status != 200 {
			t.Fatalf("subscribe: %v %+v", err, resp)
		}
	}
	bound := func() (string, hash.Hash, types.SubscriptionData) {
		t.Helper()
		es := li.List("system/subscription/")
		if len(es) != 1 {
			t.Fatalf("rig: %d subscription records bound; want 1", len(es))
		}
		ent, _ := cs.Get(es[0].Hash)
		d, err := types.SubscriptionDataFromEntity(ent)
		if err != nil {
			t.Fatal(err)
		}
		return es[0].Path, es[0].Hash, d
	}
	wrote := func(path string, h hash.Hash, d types.SubscriptionData) bool {
		t.Helper()
		ok, err := engine.subscribeWrote(cs, kp.PeerID(), path, h, d)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	putBack := func(path string, ent entity.Entity) {
		t.Helper()
		hv, _ := cs.Put(ent)
		li.Set(path, hv)
	}

	subscribe(5)
	path, r1, d1 := bound()
	if !wrote(path, r1, d1) {
		t.Fatal("control: the record subscribe wrote is not the one it wrote")
	}
	e1, _ := cs.Get(r1)

	subscribe(9) // a renewal: the same subscriber, pattern and inbox, other limits
	_, r2, d2 := bound()
	if r2 == r1 {
		t.Fatal("rig: the renewal bound the same record")
	}
	if !wrote(path, r2, d2) {
		t.Fatal("control: the renewed record is not the one subscribe wrote")
	}
	e2, _ := cs.Get(r2)
	putBack(path, e1)
	if wrote(path, r1, d1) {
		t.Fatal("the record a renewal replaced, put back, is read as the one subscribe wrote: a restart re-arms its old limits")
	}

	// The renewed record again (its mark ended with the put above, so it
	// is restored by a renewal, as the owner would), then unsubscribe.
	subscribe(9)
	_, r3, d3 := bound()
	if !wrote(path, r3, d3) {
		t.Fatal("control: the record a fresh renewal wrote is not the one it wrote")
	}
	cancel, _ := types.SubscriptionCancelData{SubscriptionID: d3.SubscriptionID}.ToEntity()
	resp, err := engine.HandleUnsubscribe(context.Background(), &handler.Request{Path: "system/subscription", Operation: "unsubscribe", Params: cancel, Context: hctx()})
	if err != nil || resp.Status != 200 {
		t.Fatalf("unsubscribe: %v %+v", err, resp)
	}
	putBack(path, e2)
	if wrote(path, r2, d2) {
		t.Fatal("a subscription record put back after unsubscribe consumed it is read as the one subscribe wrote: a restart re-arms it")
	}
}
