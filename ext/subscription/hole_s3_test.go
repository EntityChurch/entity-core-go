package subscription

import (
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/types"
)

// S-3 (arch ROUTING-2026-11-19-f §3; EXTENSION-SUBSCRIPTION §2.1: a
// subscription entity is "Stored at system/subscription/{subscription_id}").
// Engine.Load lists the WHOLE tree (li.List("")) and registers every
// system/subscription-typed entity it finds, wherever it is bound. A
// subscription entity at any other path never went through §3.1 — it was
// written by whoever could write that path — and before a restart it is not
// live. After Load it is.
//
// The end-to-end plant (a caller holding tree:put on data/* only) is
// TestHoleS3_ACallerWithPutOnItsOwnPrefixPlantsALiveSubscription in
// hole_s3_plant_test.go.

// TestHoleS3_LoadRegistersOnlyWhatIsBoundAtTheSubscriptionLocation: one
// subscription bound where §2.1 puts it (the control — Load must register
// it), and one subscription-typed entity bound at data/planted. A fresh
// engine over the same store (a restart) must register the first and not the
// second.
func TestHoleS3_LoadRegistersOnlyWhatIsBoundAtTheSubscriptionLocation(t *testing.T) {
	cs, li, kp, identity := setupSigningEngine(t)
	tok := storeDeliveryToken(t, cs, identity)
	// The subscriber's own live capability, held with its granter's identity
	// and signature as subscribe would have kept them.
	subCapEnt := MintSubscriberCap(t, cs, li, identity.ContentHash, []string{"/*/*"}, "get")
	signHeld(t, cs, li, kp, identity, subCapEnt)
	subCap := subCapEnt.ContentHash
	mk := func(id, path string) {
		t.Helper()
		ent, err := types.SubscriptionData{
			SubscriptionID:     id,
			Pattern:            "/local/*",
			Events:             []string{"created", "updated", "deleted"},
			DeliverURI:         "/attacker/system/inbox/loot",
			DeliverOperation:   "receive",
			SubscriberIdentity: identity.ContentHash,
			DeliverToken:       tok,
			CreatedAt:          uint64(time.Now().UnixMilli()),
			IncludePayload:     true,
			// Both carry the stored pair, so only the location differs.
			Disclosure:           types.SubscriptionDisclosureHashes,
			SubscriberCapability: subCap,
		}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		h, err := cs.Put(ent)
		if err != nil {
			t.Fatal(err)
		}
		if err := li.Set(path, h); err != nil {
			t.Fatal(err)
		}
		armAsSubscribed(t, cs, kp.PeerID(), path, ent)
	}
	mk("sub-legit", "system/subscription/sub-legit")
	mk("sub-planted", "data/planted")

	restarted := NewEngine(cs, li, nil)
	restarted.Load(kp.PeerID())

	restarted.mu.RLock()
	_, legit := restarted.subscriptions["sub-legit"]
	_, planted := restarted.subscriptions["sub-planted"]
	restarted.mu.RUnlock()
	if !legit {
		t.Fatal("control: the subscription bound at system/subscription/sub-legit was not reloaded")
	}
	if planted {
		t.Fatal("Load registered a system/subscription entity bound at data/planted as a live subscription: " +
			"§2.1 fixes the location, and nothing at any other path went through §3.1")
	}
}
