package subscription

// The reach of -M (entity-core-protocol PROPOSAL-POST-0.8.3.33-M, DRAFT 1;
// arch ROUTING-2026-11-19-f §1) through this extension, driven in-process.
// Built only under `-tags holes`; each test asserts the spec-intended
// behaviour and is RED today. Discrimination is recorded on each test.

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// holeMSubscribe drives HandleSubscribe with include_payload on target, under a
// caller capability whose tree:get grant is include "/*/*" exclude
// getExclude(local peer id),
// with the handler's real serve bound (its manifest max_scope). It returns the
// engine, the response, and a function that binds a payload entity at path and
// returns what the engine delivered for it.
func holeMSubscribe(t *testing.T, target string, getExclude func(local crypto.PeerID) string) (*Engine, crypto.PeerID, *handler.Response, func(path string) []DeliveryRequest) {
	t.Helper()
	engine, kp, identity := setupTestEngine(t)
	cs := engine.store
	if _, err := cs.Put(identity); err != nil {
		t.Fatal(err)
	}
	excl := getExclude(kp.PeerID())
	deliverURI := "system/inbox/hole-m"
	token := makeDeliveryToken(t, kp, identity, deliverURI, "receive")
	if _, err := cs.Put(token); err != nil {
		t.Fatal(err)
	}

	now := uint64(time.Now().UnixMilli())
	expires := now + 3600000
	callerCapData := types.CapabilityTokenData{
		Grants: []types.GrantEntry{
			{
				Handlers:   types.CapabilityScope{Include: []string{"system/subscription"}},
				Operations: types.CapabilityScope{Include: []string{"subscribe"}},
				Resources:  types.CapabilityScope{Include: []string{"/*/*"}, Exclude: []string{excl}},
			},
			{
				Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
				Operations: types.CapabilityScope{Include: []string{"get"}},
				Resources:  types.CapabilityScope{Include: []string{"/*/*"}, Exclude: []string{excl}},
			},
		},
		Granter:   types.SingleSigGranter(identity.ContentHash),
		Grantee:   identity.ContentHash,
		CreatedAt: now,
		ExpiresAt: &expires,
	}
	callerCap, err := callerCapData.ToEntity()
	if err != nil {
		t.Fatal(err)
	}

	params, err := types.SubscriptionRequestData{
		DeliverTo:      types.DeliverySpec{URI: deliverURI, Operation: "receive"},
		DeliverToken:   token.ContentHash,
		IncludePayload: true,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}

	hctx := &handler.HandlerContext{
		AuthorHash:       identity.ContentHash,
		LocalPeerID:      kp.PeerID(),
		Store:            cs,
		LocationIndex:    engine.locationIndex,
		Resource:         &types.ResourceTarget{Targets: []string{target}},
		Included:         map[hash.Hash]entity.Entity{token.ContentHash: token, identity.ContentHash: identity},
		CallerCapability: callerCap,
		ServeBound:       NewHandler(engine).Manifest().MaxScope,
	}
	resp, err := engine.HandleSubscribe(context.Background(), &handler.Request{
		Path: "system/subscription", Operation: "subscribe", Params: params, Context: hctx,
	})
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var delivered []DeliveryRequest
	engine.Deliver = func(_ context.Context, req DeliveryRequest) error {
		mu.Lock()
		delivered = append(delivered, req)
		mu.Unlock()
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	engine.StartDelivery(ctx)

	bind := func(path string) []DeliveryRequest {
		raw, _ := ecf.Encode(map[string]string{"secret": "the excluded body"})
		ent, _ := entity.NewEntity("test/secret-doc", cbor.RawMessage(raw))
		if _, err := cs.Put(ent); err != nil {
			t.Fatal(err)
		}
		engine.OnTreeChange(store.TreeChangeEvent{Path: path, Hash: ent.ContentHash, ChangeType: store.ChangeCreated})
		time.Sleep(100 * time.Millisecond)
		mu.Lock()
		defer mu.Unlock()
		var out []DeliveryRequest
		for _, d := range delivered {
			if _, ok := d.Included[ent.ContentHash]; ok {
				out = append(out, d)
			}
		}
		return out
	}
	return engine, kp.PeerID(), resp, bind
}

// TestHoleM_SubscribeIncludePayload_PeerWildcardExcludeDeliversTheExcludedBody
// is -M row M-e at go, Trace 1, end to end in-process.
//
// The hole: the subscriber's tree:get grant is include "/*/*" exclude
// "/*/secret/*". It subscribes to "/{P}/secret/*" with include_payload. The
// §2.3 read check (CheckCallerPathBounded → CheckPathPermission's pattern-
// subject arm) asks PatternsOverlap("/{P}/secret/*", "/*/secret/*"), gets
// false, and admits. Delivery does not re-check (engine.go OnTreeChange
// attaches the entity whenever sub.data.IncludePayload), so every entity bound
// under the excluded subtree is shipped to the subscriber with its bytes.
// G-3 (matchPattern has no "/*/" arm) does NOT block this trace: the stored
// subscription pattern is the concrete "/{P}/secret/*", which matchPattern's
// subtree arm matches.
//
// Spec: EXTENSION-SUBSCRIPTION §2.3 (include_payload requires read
// authorization over the subscribed resource); core §6.3 "A pattern subject";
// §5.2 check_resource_scope pattern arm.
//
// The fix must make true: subscribe answers 403 payload_unauthorized and
// nothing is delivered for a binding under /{P}/secret/.
//
// Mutation (2026-11-20): GREEN with PatternsOverlap patched segment-wise and
// with -M §4's after_peer form; reverted.
func TestHoleM_SubscribeIncludePayload_PeerWildcardExcludeDeliversTheExcludedBody(t *testing.T) {
	// The peer-relative spelling "secret/*" is what a subscriber naturally
	// sends; it canonicalizes to /{local}/secret/*.
	_, P, resp, bind := holeMSubscribe(t, "secret/*", func(crypto.PeerID) string { return "/*/secret/*" })
	if resp.Status != 403 {
		code, _ := types.ErrorDataFromEntity(resp.Result)
		t.Errorf("M-e: include_payload subscribe to secret/* under a tree:get grant excluding /*/secret/* answered %d (%s); want 403 payload_unauthorized", resp.Status, code.Code)
	}
	if got := bind("/" + string(P) + "/secret/doc"); len(got) != 0 {
		t.Errorf("M-e: a binding under the excluded /{P}/secret/ was delivered WITH ITS BYTES to the subscriber (%d deliveries carrying the entity)", len(got))
	}
}

// TestHoleM_SubscribeIncludePayload_ConcreteExcludeVsPeerWildcardSubscription
// is Trace 2 (M-b's shape) through the same route.
//
// The hole: tree:get grant include "/*/*" exclude "/{P}/secret/*"; subscribe
// to "/*/secret/*" with include_payload. The read check admits (the same
// PatternsOverlap miss, operands reversed). At go TODAY nothing is delivered,
// but only because of G-3: ext/subscription matchPattern has no "/*/" arm, so
// the stored pattern "/*/secret/*" matches no path at all (see
// TestHoleM_G3_SubscriptionMatcherReadsThePeerWildcard). The admission is the
// defect; G-3 is an accidental second wall. Fixing G-3 alone, before -M, makes
// this trace deliver the excluded bodies (measured 2026-11-20 by patching
// matchPattern with a "/*/" arm: the delivery assertion below went RED).
//
// Spec: as above.
//
// The fix must make true: subscribe answers 403 payload_unauthorized.
// Mutation (2026-11-20): GREEN under either PatternsOverlap patch; reverted.
func TestHoleM_SubscribeIncludePayload_ConcreteExcludeVsPeerWildcardSubscription(t *testing.T) {
	_, P, resp, bind := holeMSubscribe(t, "/*/secret/*", func(local crypto.PeerID) string { return "/" + string(local) + "/secret/*" })
	if resp.Status != 403 {
		code, _ := types.ErrorDataFromEntity(resp.Result)
		t.Errorf("M-b via §2.3: include_payload subscribe to /*/secret/* under a tree:get grant excluding /{P}/secret/* answered %d (%s); want 403 payload_unauthorized", resp.Status, code.Code)
	}
	got := bind("/" + string(P) + "/secret/doc")
	t.Logf("Trace 2 deliveries carrying the excluded entity: %d (0 today only because of G-3)", len(got))
	if len(got) != 0 {
		t.Errorf("M-b via §2.3: a binding under the excluded /{P}/secret/ was delivered WITH ITS BYTES (%d deliveries)", len(got))
	}
}

// TestHoleM_G3_SubscriptionMatcherReadsThePeerWildcard is G-3 (arch
// ROUTING-2026-11-19-f §3), probed because it decides whether -M's Trace 2
// reaches delivery at go.
//
// The hole: matchPattern (engine.go) knows exact, trailing "/*" and bare "*",
// and compares a leading "/*/" as characters, so a subscription to every
// peer's "data" subtree matches no tree change at all. Not a leak: a
// functional miss that currently walls off Trace 2.
//
// Spec: EXTENSION-SUBSCRIPTION §4.3 (patterns match "with the same matching
// rules as" core §5.4, whose matches_pattern has the peer-wildcard arm).
//
// The fix must make true: "/*/data/*" matches "/{P}/data/x" and not
// "/{P}/other/x". -M does NOT fix this; the discriminating patch is a "/*/"
// arm in matchPattern (or calling capability.MatchesPattern). ORDER MATTERS:
// fix -M before or with G-3, never G-3 alone. Mutation (2026-11-20): a "/*/"
// arm delegating to capability.MatchesPattern turns this GREEN, and with it
// alone the Trace 2 test above delivered the excluded entity (1 delivery);
// reverted.
func TestHoleM_G3_SubscriptionMatcherReadsThePeerWildcard(t *testing.T) {
	P := "2K7cag36k7QtEtCaD7Ra5haWoJgUrzbAwebxtU2P9CyWa2"
	if matchPattern("/*/data/*", "/"+P+"/other/x") {
		t.Fatal("control: /*/data/* must not match another subtree")
	}
	if !matchPattern("/*/data/*", "/"+P+"/data/x") {
		t.Error("G-3: subscription pattern /*/data/* does not match /{P}/data/x (no peer-wildcard arm)")
	}
}

// TestHoleM_DeliveryTokenScopeReadsThePeerWildcard probes the other matcher in
// this extension, scopeIncludes (handler.go), used by
// validateDeliveryTokenScope at subscribe.
//
// The hole (over-refusal, fail-closed): a delivery token granting receive on
// "/*/system/inbox/*" — every peer's inbox — does not cover the deliver_to
// URI "/{P}/system/inbox/x", because scopeIncludes compares "/*/" as
// characters. A legitimate subscription is refused 403
// deliver_token_insufficient. It also never reads the scope's exclude (no
// exclude can narrow what this pre-check admits); the delivery itself is
// dispatched under the token and re-checked there, so that half is not a leak.
//
// Spec: core §5.4 matches_pattern (resources are path-scope, §5.2 "Scope
// types").
//
// The fix must make true: the token covers the inbox URI. Mutation
// (2026-11-20): a "/*/" arm in scopeIncludes delegating to
// capability.MatchesPattern turns it GREEN; reverted. -M does not touch it.
func TestHoleM_DeliveryTokenScopeReadsThePeerWildcard(t *testing.T) {
	P := "2K7cag36k7QtEtCaD7Ra5haWoJgUrzbAwebxtU2P9CyWa2"
	tok := types.CapabilityTokenData{Grants: []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/inbox/*"}},
		Operations: types.CapabilityScope{Include: []string{"receive"}},
		Resources:  types.CapabilityScope{Include: []string{"/*/system/inbox/*"}},
	}}}
	if !validateDeliveryTokenScope(tok, "/"+P+"/system/inbox/x", "receive") {
		t.Error("a delivery token on /*/system/inbox/* does not cover /{P}/system/inbox/x (scopeIncludes has no peer-wildcard arm)")
	}
}
