package subscription

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// -41-B G7 (DRAFT 6), check_creator_authority's arm; row G7-c at subscribe.
// The deliver_token is carried; its parent P, a root the inbox's peer granted,
// is not. The answer must not say whether this peer holds P. With the old
// store arms, a held P (and its signature) completed the chain for the
// provenance check and for SB1, and the subscriber, in neither, met 403
// embedded_cap_unauthorized; a P not held stopped at provenance.
func TestG7cSubscribeAnswersTheSameWhetherOrNotTheStoreHoldsTheParent(t *testing.T) {
	answer := func(held bool) (uint, string) {
		engine, kp, identity := setupTestEngine(t)
		otherKP, _ := crypto.Generate()
		otherID, _ := otherKP.IdentityEntity()
		deliverURI := entity.Scheme + string(otherKP.PeerID()) + "/system/inbox/x"
		cs := store.NewMemoryContentStore()
		li := store.NewMemoryLocationIndex()

		root := makeDeliveryTokenWithGranterGrantee(t,
			otherID.ContentHash, otherID.ContentHash, nil, deliverURI, "receive")
		rootSig := signFor(t, otherKP, otherID, root)
		parent := root.ContentHash
		if held {
			// Held as a delivered chain is: the root, its granter's
			// signature at the invariant pointer, every identity it names.
			for _, e := range []entity.Entity{root, rootSig, otherID, identity} {
				if _, err := cs.Put(e); err != nil {
					t.Fatal(err)
				}
			}
			if err := li.Set(types.InvariantSignaturePath(string(otherKP.PeerID()), root.ContentHash), rootSig.ContentHash); err != nil {
				t.Fatal(err)
			}
		} else {
			parent = hash.Hash{Algorithm: hash.AlgorithmSHA256}
			for i := 0; i < hash.SHA256DigestSize; i++ {
				parent.Digest[i] = byte(i + 3)
			}
		}
		leaf := makeDeliveryTokenWithGranterGrantee(t,
			otherID.ContentHash, identity.ContentHash, &parent, deliverURI, "receive")
		leafSig := signFor(t, otherKP, otherID, leaf)
		params, _ := types.SubscriptionRequestData{
			DeliverTo:    types.DeliverySpec{URI: deliverURI, Operation: "receive"},
			DeliverToken: leaf.ContentHash,
		}.ToEntity()
		hctx := &handler.HandlerContext{
			AuthorHash:        identity.ContentHash,
			LocalPeerID:       kp.PeerID(),
			LocalIdentityHash: identity.ContentHash,
			Store:             cs,
			LocationIndex:     li,
			Resource:          &types.ResourceTarget{Targets: []string{"local/data/*"}},
			CallerCapability:  MintSubscriberCap(t, nil, nil, hash.Hash{}, []string{"local/data/*"}),
			Included: map[hash.Hash]entity.Entity{
				leaf.ContentHash:     leaf,
				leafSig.ContentHash:  leafSig,
				identity.ContentHash: identity,
				otherID.ContentHash:  otherID,
			},
		}
		resp, err := engine.HandleSubscribe(context.Background(), &handler.Request{
			Path: "system/subscription", Operation: "subscribe", Params: params, Context: hctx,
		})
		if err != nil {
			t.Fatal(err)
		}
		e, _ := types.ErrorDataFromEntity(resp.Result)
		return uint(resp.Status), e.Code
	}
	hSt, hCode := answer(true)
	nSt, nCode := answer(false)
	t.Logf("held %d %q; not held %d %q", hSt, hCode, nSt, nCode)
	if hSt != nSt || hCode != nCode {
		t.Fatalf("parent held: %d %q; not held: %d %q: they must be identical", hSt, hCode, nSt, nCode)
	}
	if hSt < 400 {
		t.Fatalf("an uncarried parent subscribed: %d %q", hSt, hCode)
	}
}
