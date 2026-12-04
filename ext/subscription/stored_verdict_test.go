package subscription

import (
	"context"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// The stored verdict — A-67 DRAFT 3 Amendment 1 §13.1 (arch
// ROUTING-2026-11-20-e G-20b-4 (c)): subscribe stores `disclosure` and the
// hash of the capability the subscriber carried on the subscription entity,
// and stores that capability's entity. A loading engine arms no subscription
// lacking either, and guesses no default.

func TestStoredVerdict_SubscribeStoresDisclosureAndTheCarriedCapability(t *testing.T) {
	r := newLeanRig(t)
	// Minted into no store: what is held afterwards, subscribe stored.
	callerCap := MintSubscriberCap(t, nil, nil, r.identity.ContentHash, []string{"local/data/*"}, "list")
	if st := r.subscribe(t, "local/data/*", callerCap, false); st != 200 {
		t.Fatalf("subscribe: %d", st)
	}
	entries := r.engine.locationIndex.List("system/subscription/")
	if len(entries) != 1 {
		t.Fatalf("%d subscriptions bound, want 1", len(entries))
	}
	ent, ok := r.engine.store.Get(entries[0].Hash)
	if !ok {
		t.Fatal("subscription entity not stored")
	}
	d, err := types.SubscriptionDataFromEntity(ent)
	if err != nil {
		t.Fatal(err)
	}
	if d.Disclosure != types.SubscriptionDisclosureEvent {
		t.Errorf("stored disclosure %q, want %q", d.Disclosure, types.SubscriptionDisclosureEvent)
	}
	if d.SubscriberCapability != callerCap.ContentHash {
		t.Errorf("stored subscriber capability %v, want the carried %v", d.SubscriberCapability, callerCap.ContentHash)
	}
	if !r.engine.store.Has(callerCap.ContentHash) {
		t.Error("the carried capability's entity was not stored")
	}
}

func TestStoredVerdict_LoadArmsNoRecordWithoutThePair(t *testing.T) {
	cs, li, kp, identity := setupSigningEngine(t)
	tok := storeDeliveryToken(t, cs, identity)
	// A live capability of the subscriber's own, held as subscribe holds it:
	// the control is the only record whose pair also re-decides.
	capEnt := MintSubscriberCap(t, cs, li, identity.ContentHash, []string{"/*/*"}, "get")
	signHeld(t, cs, li, kp, identity, capEnt)
	capH := capEnt.ContentHash
	bind := func(id, disclosure string, subCap hash.Hash) {
		t.Helper()
		ent, err := types.SubscriptionData{
			SubscriptionID:       id,
			Pattern:              "/local/*",
			Events:               []string{"created"},
			DeliverURI:           "system/inbox/n",
			DeliverOperation:     "receive",
			SubscriberIdentity:   identity.ContentHash,
			DeliverToken:         tok,
			CreatedAt:            uint64(time.Now().UnixMilli()),
			Disclosure:           disclosure,
			SubscriberCapability: subCap,
		}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		h, err := cs.Put(ent)
		if err != nil {
			t.Fatal(err)
		}
		if err := li.Set("system/subscription/"+id, h); err != nil {
			t.Fatal(err)
		}
	}
	bind("sub-whole", types.SubscriptionDisclosureEvent, capH)          // control
	bind("sub-pre-pair", "", hash.Hash{})                               // written before the pair existed
	bind("sub-no-cap", types.SubscriptionDisclosureHashes, hash.Hash{}) // verdict, no capability
	bind("sub-no-verdict", "", capH)                                    // capability, no verdict
	bind("sub-unknown-verdict", "everything", capH)                     // a level no rule names
	bind("sub-paths", "paths", capH)                                    // the level G-20d-3 removed

	e := NewEngine(cs, li, nil)
	e.Load(kp.PeerID())
	e.mu.RLock()
	defer e.mu.RUnlock()
	if _, ok := e.subscriptions["sub-whole"]; !ok {
		t.Fatal("control: a record with both halves of the pair was not armed")
	}
	for _, id := range []string{"sub-pre-pair", "sub-no-cap", "sub-no-verdict", "sub-unknown-verdict", "sub-paths"} {
		if _, ok := e.subscriptions[id]; ok {
			t.Errorf("Load armed %s, which lacks the stored disclosure/capability pair", id)
		}
	}
}

// A request context with no caller capability is not a verified request:
// subscribe stores nothing it could not re-arm.
func TestStoredVerdict_SubscribeWithoutACallerCapabilityStoresNothing(t *testing.T) {
	r := newLeanRig(t)
	const deliverURI = "system/inbox/n"
	token := makeDeliveryToken(t, r.kp, r.identity, deliverURI, "receive")
	params, _ := types.SubscriptionRequestData{
		DeliverTo:    types.DeliverySpec{URI: deliverURI, Operation: "receive"},
		DeliverToken: token.ContentHash,
	}.ToEntity()
	hctx := &handler.HandlerContext{
		AuthorHash: r.identity.ContentHash, LocalPeerID: r.kp.PeerID(),
		Store: r.engine.store, LocationIndex: r.engine.locationIndex,
		Resource: &types.ResourceTarget{Targets: []string{"local/data/*"}},
		Included: map[hash.Hash]entity.Entity{token.ContentHash: token, r.identity.ContentHash: r.identity},
	}
	resp, err := r.engine.HandleSubscribe(context.Background(), &handler.Request{
		Path: "system/subscription", Operation: "subscribe", Params: params, Context: hctx})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != 403 {
		t.Fatalf("subscribe with no caller capability, not the peer's own act: %d, want 403 (A-67 Am. 3 §15.6, H-13)", resp.Status)
	}
	if n := len(r.engine.locationIndex.List("system/subscription/")); n != 0 {
		t.Fatalf("%d subscriptions bound", n)
	}
}
