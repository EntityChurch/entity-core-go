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

// makeDeliveryTokenWithGranterGrantee constructs a deliver_token with
// explicitly-controlled granter/grantee/parent fields. Used by SB1 tests to
// vary the chain shape so we can observe the chain-root check in isolation.
func makeDeliveryTokenWithGranterGrantee(t *testing.T, granter, grantee hash.Hash, parent *hash.Hash, deliverURI, deliverOp string) entity.Entity {
	t.Helper()
	now := uint64(time.Now().UnixMilli())
	expires := now + 3600000
	capData := types.CapabilityTokenData{
		Grants: []types.GrantEntry{
			{
				Handlers:   types.CapabilityScope{Include: []string{"system/inbox/*"}},
				Resources:  types.CapabilityScope{Include: []string{deliverURI}},
				Operations: types.CapabilityScope{Include: []string{deliverOp}},
			},
		},
		Granter:   types.SingleSigGranter(granter),
		Grantee:   grantee,
		Parent:    parent,
		CreatedAt: now,
		ExpiresAt: &expires,
	}
	ent, err := capData.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return ent
}

func TestSB1AdversaryReferencesAdminTokenRejected(t *testing.T) {
	// Subscriber (writer) is adv. Admin issued a deliver_token authorizing
	// delivery to admin's inbox; that token exists in the local store from
	// a prior legitimate flow. Adversary tries to subscribe and reference
	// admin's token to spam admin's inbox. SB1 must reject.
	//
	// Admin is the local peer and its inbox is local, so the token is one
	// the inbox's peer minted for this peer: provenance (deliver-token
	// DRAFT 2 §2) passes, and only SB1 — adv is not in its chain — refuses.
	engine, adminKP, adminID := setupTestEngine(t)

	advKP, _ := crypto.Generate()
	advID, _ := advKP.IdentityEntity()

	deliverURI := "system/inbox/admin-inbox"
	adminToken, included := makeDeliveryToken(t, adminKP, adminID, deliverURI, "receive")
	included[advID.ContentHash] = advID
	subReqData := types.SubscriptionRequestData{
		DeliverTo:    types.DeliverySpec{URI: deliverURI, Operation: "receive"},
		DeliverToken: adminToken.ContentHash,
	}
	params, err := subReqData.ToEntity()
	if err != nil {
		t.Fatal(err)
	}

	hctx := &handler.HandlerContext{
		AuthorHash:        advID.ContentHash,
		LocalPeerID:       adminKP.PeerID(),
		LocalIdentityHash: adminID.ContentHash,
		Store:             store.NewMemoryContentStore(),
		LocationIndex:     store.NewMemoryLocationIndex(),
		Resource:          &types.ResourceTarget{Targets: []string{"local/data/*"}},
		CallerCapability:  MintSubscriberCap(t, nil, nil, hash.Hash{}, []string{"local/data/*"}),
		Included:          included,
	}
	req := &handler.Request{
		Path:      "system/subscription",
		Operation: "subscribe",
		Params:    params,
		Context:   hctx,
	}

	resp, err := engine.HandleSubscribe(context.Background(), req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.Status != 403 {
		t.Fatalf("expected 403, got %d", resp.Status)
	}
	errData, _ := types.ErrorDataFromEntity(resp.Result)
	if errData.Code != "embedded_cap_unauthorized" {
		t.Fatalf("expected embedded_cap_unauthorized, got %q", errData.Code)
	}
}

func TestSB1SubscriberIssuesOwnTokenAccepted(t *testing.T) {
	// Subscriber issues their own deliver_token (granter=subscriber).
	// Writer is in granter chain → SB1 passes.
	// The subscriber is the local peer, so the token is also one the
	// inbox's peer minted for this peer (deliver-token DRAFT 2 §2).
	engine, kp, identity := setupTestEngine(t)

	deliverURI := "system/inbox/my-inbox"
	token, included := makeDeliveryToken(t, kp, identity, deliverURI, "receive")
	subReqData := types.SubscriptionRequestData{
		DeliverTo:    types.DeliverySpec{URI: deliverURI, Operation: "receive"},
		DeliverToken: token.ContentHash,
	}
	params, _ := subReqData.ToEntity()

	hctx := &handler.HandlerContext{
		AuthorHash:        identity.ContentHash,
		LocalPeerID:       kp.PeerID(),
		LocalIdentityHash: identity.ContentHash,
		Store:             store.NewMemoryContentStore(),
		LocationIndex:     store.NewMemoryLocationIndex(),
		Resource:          &types.ResourceTarget{Targets: []string{"local/data/*"}},
		CallerCapability:  MintSubscriberCap(t, nil, nil, hash.Hash{}, []string{"local/data/*"}),
		Included:          included,
	}
	req := &handler.Request{
		Path:      "system/subscription",
		Operation: "subscribe",
		Params:    params,
		Context:   hctx,
	}

	resp, err := engine.HandleSubscribe(context.Background(), req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.Status != 200 {
		t.Fatalf("expected 200, got %d", resp.Status)
	}
}

func TestSB1ChainUnreachable(t *testing.T) {
	// Leaf token references a parent not in envelope or store. Until
	// deliver-token DRAFT 2 SB1 surfaced this as 404 chain_unreachable. The
	// provenance check (DRAFT 2 §2) now runs before SB1 and walks the same
	// chain from the same sources (included, then the store): a parent that
	// does not resolve means the token cannot be shown to be one the inbox's
	// peer minted for this peer, so subscribe refuses 403
	// deliver_token_insufficient before SB1 is reached. SB1's
	// chain_unreachable arm is unreachable from HandleSubscribe.
	engine, kp, identity := setupTestEngine(t)

	otherKP, _ := crypto.Generate()
	otherID, _ := otherKP.IdentityEntity()
	deliverURI := entity.Scheme + string(otherKP.PeerID()) + "/system/inbox/x"
	missingParent := hash.Hash{Algorithm: hash.AlgorithmSHA256}
	for i := 0; i < hash.SHA256DigestSize; i++ {
		missingParent.Digest[i] = byte(i + 1)
	}
	leaf := makeDeliveryTokenWithGranterGrantee(t,
		otherID.ContentHash, identity.ContentHash, &missingParent, deliverURI, "receive")
	leafSig := signFor(t, otherKP, otherID, leaf)

	included := map[hash.Hash]entity.Entity{
		leaf.ContentHash:     leaf,
		leafSig.ContentHash:  leafSig,
		identity.ContentHash: identity,
		otherID.ContentHash:  otherID,
	}
	subReqData := types.SubscriptionRequestData{
		DeliverTo:    types.DeliverySpec{URI: deliverURI, Operation: "receive"},
		DeliverToken: leaf.ContentHash,
	}
	params, _ := subReqData.ToEntity()
	hctx := &handler.HandlerContext{
		AuthorHash:        identity.ContentHash,
		LocalPeerID:       kp.PeerID(),
		LocalIdentityHash: identity.ContentHash,
		Store:             store.NewMemoryContentStore(),
		LocationIndex:     store.NewMemoryLocationIndex(),
		Resource:          &types.ResourceTarget{Targets: []string{"local/data/*"}},
		CallerCapability:  MintSubscriberCap(t, nil, nil, hash.Hash{}, []string{"local/data/*"}),
		Included:          included,
	}
	req := &handler.Request{
		Path:      "system/subscription",
		Operation: "subscribe",
		Params:    params,
		Context:   hctx,
	}

	resp, err := engine.HandleSubscribe(context.Background(), req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.Status != 403 {
		t.Fatalf("expected 403, got %d", resp.Status)
	}
	errData, _ := types.ErrorDataFromEntity(resp.Result)
	if errData.Code != "deliver_token_insufficient" {
		t.Fatalf("expected deliver_token_insufficient, got %q", errData.Code)
	}
	if n := len(hctx.LocationIndex.List("system/subscription/")); n != 0 {
		t.Fatalf("%d subscriptions stored on a refused subscribe", n)
	}
}

func TestSB1MultiLevelChainWriterIsLeafGranter(t *testing.T) {
	// 3-peer subscribe pattern from FEEDBACK §1.3 option (c): root issued by
	// other-peer to subscriber; subscriber re-attenuates leaf to delivery
	// agent. Subscriber is leaf granter → SB1 passes.
	//
	// The delivery agent is the local peer and the inbox is other-peer's,
	// so the chain is rooted at the peer the uri names and its leaf is
	// granted to this peer: provenance (deliver-token DRAFT 2 §2) passes.
	// The scopes name the inbox by its absolute uri, so they read the same
	// under every link's granter and the leaf attenuates the root.
	engine, agentKP, agentID := setupTestEngine(t)
	otherKP, _ := crypto.Generate()
	otherID, _ := otherKP.IdentityEntity()
	subscriberKP, _ := crypto.Generate()
	subscriberIdentity, _ := subscriberKP.IdentityEntity()

	deliverURI := entity.Scheme + string(otherKP.PeerID()) + "/system/inbox/x"

	root := makeDeliveryTokenWithGranterGrantee(t,
		otherID.ContentHash, subscriberIdentity.ContentHash, nil, deliverURI, "receive")
	rootHash := root.ContentHash
	leaf := makeDeliveryTokenWithGranterGrantee(t,
		subscriberIdentity.ContentHash, agentID.ContentHash, &rootHash, deliverURI, "receive")
	rootSig := signFor(t, otherKP, otherID, root)
	leafSig := signFor(t, subscriberKP, subscriberIdentity, leaf)

	included := map[hash.Hash]entity.Entity{
		root.ContentHash:               root,
		leaf.ContentHash:               leaf,
		rootSig.ContentHash:            rootSig,
		leafSig.ContentHash:            leafSig,
		subscriberIdentity.ContentHash: subscriberIdentity,
		otherID.ContentHash:            otherID,
		agentID.ContentHash:            agentID,
	}
	subReqData := types.SubscriptionRequestData{
		DeliverTo:    types.DeliverySpec{URI: deliverURI, Operation: "receive"},
		DeliverToken: leaf.ContentHash,
	}
	params, _ := subReqData.ToEntity()
	hctx := &handler.HandlerContext{
		AuthorHash:        subscriberIdentity.ContentHash,
		LocalPeerID:       agentKP.PeerID(),
		LocalIdentityHash: agentID.ContentHash,
		Store:             store.NewMemoryContentStore(),
		LocationIndex:     store.NewMemoryLocationIndex(),
		Resource:          &types.ResourceTarget{Targets: []string{"local/data/*"}},
		CallerCapability:  MintSubscriberCap(t, nil, nil, hash.Hash{}, []string{"local/data/*"}),
		Included:          included,
	}
	req := &handler.Request{
		Path:      "system/subscription",
		Operation: "subscribe",
		Params:    params,
		Context:   hctx,
	}

	resp, err := engine.HandleSubscribe(context.Background(), req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.Status != 200 {
		errData, _ := types.ErrorDataFromEntity(resp.Result)
		t.Fatalf("expected 200, got %d (%s: %s)", resp.Status, errData.Code, errData.Message)
	}
}
