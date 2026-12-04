//go:build holes

package subscription

import (
	"context"
	"sync"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestHoleA67_SubscriptionNotificationHashesWithoutGet — EXTENSION-SUBSCRIPTION
// notification `hash` / `previous_hash` (go's -19-f §1 "where callers learn
// hashes they cannot read"; the hash-learning half of A-67, beside the merge
// conflict's existing_hash).
//
// The hole: `get` on the pattern is checked only when include_payload is set.
// A subscriber holding `subscribe` and no `get` is delivered, for every change
// under the pattern, the hash now bound and the one it replaced: hashes of
// entities it may not read, which every hash-taking road above then accepts
// as names.
//
// What the fix must make true: a subscriber that may not `get` the changed
// path is either refused at subscribe or delivered notifications that carry
// neither hash.
func TestHoleA67_SubscriptionNotificationHashesWithoutGet(t *testing.T) {
	engine, kp, identity := setupTestEngine(t)
	const deliverURI = "system/inbox/n"
	token := makeDeliveryToken(t, kp, identity, deliverURI, "receive")
	now := uint64(time.Now().UnixMilli())
	expires := now + 3600000
	callerCap, err := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/subscription"}},
			Resources:  types.CapabilityScope{Include: []string{"local/data/*"}},
			Operations: types.CapabilityScope{Include: []string{"subscribe"}},
		}},
		Granter:   types.SingleSigGranter(identity.ContentHash),
		Grantee:   identity.ContentHash,
		CreatedAt: now,
		ExpiresAt: &expires,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	params, _ := types.SubscriptionRequestData{
		DeliverTo:    types.DeliverySpec{URI: deliverURI, Operation: "receive"},
		DeliverToken: token.ContentHash,
	}.ToEntity()
	cs := store.NewMemoryContentStore()
	cs.Put(identity)
	hctx := &handler.HandlerContext{
		AuthorHash: identity.ContentHash, LocalPeerID: kp.PeerID(), Store: cs,
		LocationIndex:    store.NewMemoryLocationIndex(),
		Resource:         &types.ResourceTarget{Targets: []string{"local/data/*"}},
		Included:         map[hash.Hash]entity.Entity{token.ContentHash: token, identity.ContentHash: identity},
		CallerCapability: callerCap,
	}
	resp, err := engine.HandleSubscribe(context.Background(), &handler.Request{
		Path: "system/subscription", Operation: "subscribe", Params: params, Context: hctx})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != 200 {
		return // refused at subscribe: the fix's first shape
	}

	var mu sync.Mutex
	engine.store.Put(token) // the delivery worker reads the token from the engine store
	var delivered []DeliveryRequest
	engine.Deliver = func(_ context.Context, req DeliveryRequest) error {
		mu.Lock()
		delivered = append(delivered, req)
		mu.Unlock()
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	engine.StartDelivery(ctx)
	newH := hash.Hash{Algorithm: 0x00, Digest: hash.ExtendDigest([32]byte{9})}
	oldH := hash.Hash{Algorithm: 0x00, Digest: hash.ExtendDigest([32]byte{8})}
	engine.OnTreeChange(store.TreeChangeEvent{Path: "/" + string(kp.PeerID()) + "/local/data/doc", Hash: newH, PreviousHash: oldH, ChangeType: store.ChangeModified})
	time.Sleep(50 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	if len(delivered) == 0 {
		t.Fatal("rig: the subscription was accepted but nothing was delivered")
	}
	n, err := types.SubscriptionNotificationDataFromEntity(delivered[0].Params)
	if err != nil {
		t.Fatal(err)
	}
	if n.Hash == newH || n.PreviousHash == oldH {
		t.Errorf("a subscriber without get on local/data/doc was delivered its hash %v and previous_hash %v", n.Hash == newH, n.PreviousHash == oldH)
	}
}
