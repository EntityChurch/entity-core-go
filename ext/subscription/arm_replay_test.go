package subscription

import (
	"context"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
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

// TestARMReplay1_AnEntryItsLimitEndedIsNotReArmedByARestart is ARM-REPLAY-1 at
// SUBSCRIPTION's limit end (binding-admission §24.1, §25.1, enumerated by
// enders): an entry terminateSubscription ended, its old bytes bound back, is
// not armed by the next start's Load. The running engine forgot it at the
// end, so a restart is the only road on which the proof decides. No commit
// observer: the ender must end the proof itself. Control: an entry left in
// place is armed by Load.
//
// Red before: terminateSubscription released the generations only through an
// index that could qualify a path, and never the written mark, so on any
// other index both survived and Load re-armed the entry (measured
// 2026-12-13 on this rig, whose index cannot qualify).
func TestARMReplay1_AnEntryItsLimitEndedIsNotReArmedByARestart(t *testing.T) {
	for _, ended := range []bool{false, true} {
		// The rig of TestLoadRedecide_ARemoteSubscribersSubscriptionSurvivesARestart:
		// a remote subscriber, its capability signed by this peer and carried.
		r := newLeanRig(t)
		remoteKP, err := crypto.Generate()
		if err != nil {
			t.Fatal(err)
		}
		remote, err := remoteKP.IdentityEntity()
		if err != nil {
			t.Fatal(err)
		}
		r.engine.store.Put(r.identity)
		now := uint64(time.Now().UnixMilli())
		exp := now + 3_600_000
		c, err := types.CapabilityTokenData{
			Grants: subscribeGrant(), Granter: types.SingleSigGranter(r.identity.ContentHash), Grantee: remote.ContentHash,
			CreatedAt: now - 1, ExpiresAt: &exp,
		}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		r.record(t, c)
		sig, err := types.SignatureData{Target: c.ContentHash, Signer: r.identity.ContentHash, Signature: r.kp.Sign(c.ContentHash.Bytes())}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		deliverURI, token, included := remoteInboxToken(t, remoteKP, remote, r.identity, "n")
		included[c.ContentHash] = c
		included[sig.ContentHash] = sig
		maxEvents := uint64(1)
		params, _ := types.SubscriptionRequestData{
			DeliverTo: types.DeliverySpec{URI: deliverURI, Operation: "receive"}, DeliverToken: token.ContentHash,
			Limits: &types.SubscriptionLimitsData{MaxEvents: &maxEvents},
		}.ToEntity()
		hctx := &handler.HandlerContext{
			AuthorHash: remote.ContentHash, LocalPeerID: r.kp.PeerID(), LocalIdentityHash: r.identity.ContentHash,
			Store: r.engine.store, LocationIndex: r.engine.locationIndex,
			Resource:         &types.ResourceTarget{Targets: []string{"local/data/*"}},
			Included:         included,
			CallerCapability: c,
			CarriedSignatures: map[hash.Hash][]handler.CarriedSignature{c.ContentHash: {{
				Path:      types.InvariantSignaturePath(string(r.kp.PeerID()), c.ContentHash),
				Signature: sig, Signer: r.identity,
			}}},
		}
		resp, err := r.engine.HandleSubscribe(context.Background(), &handler.Request{
			Path: "system/subscription", Operation: "subscribe", Params: params, Context: hctx})
		if err != nil || resp.Status != 200 {
			t.Fatalf("subscribe: %v %+v", err, resp)
		}
		id := onlySubscription(t, r)
		path := "system/subscription/" + id
		rec, ok := r.engine.locationIndex.Get(path)
		if !ok {
			t.Fatalf("rig: no entry at %s", path)
		}
		if ended {
			r.engine.terminateSubscription(id, "max_events_reached")
			if _, ok := r.engine.locationIndex.Get(path); ok {
				t.Fatal("rig: the limit end left the entry bound")
			}
			r.engine.locationIndex.Set(path, rec) // the old bytes, bound back
		}
		_, armedAfter := armed(restart(r), id)
		switch {
		case !ended && !armedAfter:
			t.Fatal("control: an entry left in place was not armed after a restart")
		case ended && armedAfter:
			t.Fatal("an entry its limit ended, its old bytes bound back, was armed again after a restart: the proof outlived its record")
		}
	}
}
