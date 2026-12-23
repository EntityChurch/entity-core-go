package subscription

import (
	"context"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestWatching_OnlyALiveSubscriptionCoveringThePathWatches is Engine.Watching,
// the question host/process asks before an idle hangup (§5.4: "no live
// subscription on its output"). A subscription made by subscribe, its record
// in place, watches a path its pattern covers and not one it does not; with
// its record removed it no longer watches; a peer-own subscription watches
// until a limit ends it; a registration with no record behind it never does.
//
// Mutations: drop the recordArmed check → the removed-record and no-record
// rows go red; drop the limit check → the limit row; return false for
// every non-peer-own subscription → the subscribe row.
func TestWatching_OnlyALiveSubscriptionCoveringThePathWatches(t *testing.T) {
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
	deliverURI, token, included := remoteInboxToken(t, remoteKP, remote, r.identity, "w")
	included[c.ContentHash] = c
	included[sig.ContentHash] = sig
	params, _ := types.SubscriptionRequestData{
		DeliverTo: types.DeliverySpec{URI: deliverURI, Operation: "receive"}, DeliverToken: token.ContentHash,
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
	peer := "/" + string(r.kp.PeerID())

	if !r.engine.Watching(peer + "/local/data/x") {
		t.Fatal("a subscription subscribe made, its record in place, does not watch a path its pattern covers")
	}
	if r.engine.Watching(peer + "/local/other/x") {
		t.Error("a subscription watches a path its pattern does not cover")
	}
	r.engine.locationIndex.Remove("system/subscription/" + id)
	if r.engine.Watching(peer + "/local/data/x") {
		t.Error("a subscription whose record was removed still watches")
	}

	// A registration with no record behind it is not a live subscription.
	r.engine.Register(types.SubscriptionData{SubscriptionID: "planted", Pattern: peer + "/host/process/p/output/*"})
	if r.engine.Watching(peer + "/host/process/p/output/0") {
		t.Error("a registration with no record behind it watches")
	}

	// A peer-own subscription has no record; a limit still ends it.
	r.engine.RegisterPeerOwn(types.SubscriptionData{SubscriptionID: "own", Pattern: peer + "/host/process/q/output/*",
		CreatedAt: now})
	if !r.engine.Watching(peer + "/host/process/q/output/0") {
		t.Error("control: a peer-own subscription does not watch")
	}
	d := uint64(1)
	r.engine.RegisterPeerOwn(types.SubscriptionData{SubscriptionID: "own-ended", Pattern: peer + "/host/process/e/output/*",
		CreatedAt: now - 60_000, Limits: &types.SubscriptionLimitsData{MaxDurationMs: &d}})
	if r.engine.Watching(peer + "/host/process/e/output/0") {
		t.Error("a subscription past its max_duration_ms still watches")
	}
}
