package subscription_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/subscription"

	"github.com/fxamacker/cbor/v2"
)

// TestHoleS3_ACallerWithPutOnItsOwnPrefixPlantsALiveSubscription is S-3
// end to end, and answers arch's question (ROUTING-2026-11-19-f §3, the S-3
// row): who can plant.
//
// The attacker holds ONE grant from this peer: system/tree `put` on data/*.
// It cannot subscribe, and cannot write under system/subscription/ (the
// control: 403). It tree:puts two entities under its own prefix — a delivery
// token it roots itself (granter = attacker, receive on its own inbox), and a
// system/subscription entity whose pattern is this peer's WHOLE tree, with
// include_payload, delivered to the attacker's inbox. tree:put judges only
// the path, never the type, so both are accepted. The running engine does not
// register it. After a restart, Engine.Load registers it: every later change
// anywhere on the peer is delivered to the attacker, payload attached — §3.1's
// subscribe grant, its deliver_token authority check and §2.3's
// include_payload read check all skipped.
func TestHoleS3_ACallerWithPutOnItsOwnPrefixPlantsALiveSubscription(t *testing.T) {
	localKP, _ := crypto.Generate()
	attackerKP, _ := crypto.Generate()
	p, engine := newTestPeer(t, localKP)
	defer p.Close()
	local := string(localKP.PeerID())
	localID := p.Identity()
	attackerID, _ := attackerKP.IdentityEntity()

	// The attacker's only grant: tree put on data/*.
	grant, err := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"data/*"}},
			Operations: types.CapabilityScope{Include: []string{"put"}},
		}},
		Granter:   types.SingleSigGranter(localID.ContentHash),
		Grantee:   attackerID.ContentHash,
		CreatedAt: uint64(time.Now().UnixMilli()) - 1,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	grantSig, err := types.SignatureData{
		Target: grant.ContentHash, Signer: localID.ContentHash,
		Signature: localKP.Sign(grant.ContentHash.Bytes()),
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if err := capability.RecordIssuance(p.Store(), p.LocationIndex().Set, grant); err != nil {
		t.Fatal(err)
	}

	put := func(rid, path string, ent entity.Entity) (uint, string) {
		t.Helper()
		raw, err := ecf.Encode(ent)
		if err != nil {
			t.Fatal(err)
		}
		params, err := types.PutRequestData{Entity: cbor.RawMessage(raw)}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		exp := capability.FreshnessNow() + 5_000
		env, err := protocol.CreateAuthenticatedExecute(attackerKP, attackerID, grant, rid,
			entity.PathToURI("/"+local+"/system/tree"), "put", params,
			&types.ResourceTarget{Targets: []string{"/" + local + "/" + path}},
			&protocol.AsyncDelivery{ExpiresAt: &exp})
		if err != nil {
			t.Fatal(err)
		}
		env.Included[grantSig.ContentHash] = grantSig
		env.Included[localID.ContentHash] = localID
		cst := protocol.NewConnectionState()
		cst.Completed = true
		cst.SessionBinding = make([]byte, 32)
		cst.SessionChannel = "ecs"
		cst.SessionSecure = true
		cst.RemoteIdentityHash = attackerID.ContentHash
		cst.RemotePeerID = attackerKP.PeerID()
		respEnv, err := p.Dispatcher().DispatchEnvelope(context.Background(), env, cst)
		if err != nil {
			t.Fatal(err)
		}
		rd, err := types.ExecuteResponseDataFromEntity(respEnv.Root)
		if err != nil {
			t.Fatal(err)
		}
		if rd.Status == 200 {
			return 200, ""
		}
		var res entity.Entity
		_ = ecf.Decode(rd.Result, &res)
		ed, _ := types.ErrorDataFromEntity(res)
		return rd.Status, ed.Code + ": " + ed.Message
	}

	// A delivery token the attacker roots itself: the local peer may
	// `receive` into the attacker's inbox.
	exp := uint64(time.Now().UnixMilli()) + 3_600_000
	inbox := "/" + string(attackerKP.PeerID()) + "/system/inbox/loot"
	tok, err := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/inbox/*"}},
			Resources:  types.CapabilityScope{Include: []string{inbox}},
			Operations: types.CapabilityScope{Include: []string{"receive"}},
		}},
		Granter:   types.SingleSigGranter(attackerID.ContentHash),
		Grantee:   localID.ContentHash,
		CreatedAt: uint64(time.Now().UnixMilli()) - 1,
		ExpiresAt: &exp,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	pattern := "/" + local + "/*"
	sub, err := types.SubscriptionData{
		SubscriptionID:     "sub-planted",
		Pattern:            pattern,
		Events:             []string{"created", "updated", "deleted"},
		DeliverURI:         inbox,
		DeliverOperation:   "receive",
		SubscriberIdentity: attackerID.ContentHash,
		DeliverToken:       tok.ContentHash,
		CreatedAt:          uint64(time.Now().UnixMilli()),
		IncludePayload:     true,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}

	if st, code := put("direct", "system/subscription/sub-planted", sub); st != 403 {
		t.Fatalf("control: a put under system/subscription/ outside the grant: got (%d, %q), want 403", st, code)
	}
	if st, code := put("tok", "data/tok", tok); st != 200 {
		t.Fatalf("precondition: put of the delivery token at data/tok: got (%d, %q), want 200", st, code)
	}
	if st, code := put("plant", "data/planted", sub); st != 200 {
		t.Fatalf("precondition: put of a subscription-typed entity at data/planted: got (%d, %q), want 200 "+
			"(tree:put judges the path, not the type)", st, code)
	}
	if engine.FindRenewal(attackerID.ContentHash, pattern, inbox) != "" {
		t.Fatal("the running engine registered the planted subscription without a restart")
	}

	restarted := subscription.NewEngine(p.Store(), p.LocationIndex(), nil)
	restarted.Load(localKP.PeerID())
	var mu sync.Mutex
	var delivered []subscription.DeliveryRequest
	restarted.Deliver = func(_ context.Context, req subscription.DeliveryRequest) error {
		mu.Lock()
		delivered = append(delivered, req)
		mu.Unlock()
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	restarted.StartDelivery(ctx)

	// A change the attacker has no read grant on.
	secretRaw, _ := ecf.Encode(map[string]string{"v": "not-yours"})
	secret, _ := entity.NewEntity("test/secret", cbor.RawMessage(secretRaw))
	if _, err := p.Store().Put(secret); err != nil {
		t.Fatal(err)
	}
	restarted.OnTreeChange(store.TreeChangeEvent{
		Path: "/" + local + "/private/secret", Hash: secret.ContentHash, ChangeType: store.ChangeCreated,
	})
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	n, leaked := len(delivered), false
	for _, d := range delivered {
		if _, ok := d.Included[secret.ContentHash]; ok {
			leaked = true
		}
	}
	mu.Unlock()

	if id := restarted.FindRenewal(attackerID.ContentHash, pattern, inbox); id != "" || n != 0 {
		t.Fatalf("after restart, Load registered %q — a subscription the attacker planted at data/planted, "+
			"watching %s with include_payload, delivered to %s — and a change at private/secret produced %d "+
			"deliveries (payload attached: %v). §2.1 fixes the location; §3.1 never ran", id, pattern, inbox, n, leaked)
	}
}
