package subscription

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/store"
)

// subscriptionGrant installs SUBSCRIPTION's declared grant, signed by kp as a
// peer installs it at start: the engine's own writes (a lost marker, a
// termination, the marker sweep) go under it (core -C Am. 8 §14), and a
// fixture without it writes none of them.
func subscriptionGrant(t testing.TB, cs store.ContentStore, li store.LocationIndex, kp crypto.Keypair, identity entity.Entity) {
	t.Helper()
	if _, err := peer.InstallHandlerGrant(kp, identity, cs, li, handlerPattern, NewHandler(nil).Manifest().InternalScope); err != nil {
		t.Fatal(err)
	}
}

// anyGrant is subscriptionGrant under a fresh key, for a fixture whose
// engine names no local peer (the grant is then read without verification,
// as dispatch reads it there).
func anyGrant(t testing.TB, cs store.ContentStore, li store.LocationIndex) {
	t.Helper()
	kp, _ := crypto.Generate()
	id, _ := kp.IdentityEntity()
	subscriptionGrant(t, cs, li, kp, id)
}

// TestEngineWritesUnderSubscriptionsGrant — row 64 arm (d) at the engine
// (core -C Am. 8 §14): a lost marker and a termination are written by the
// engine's own code, on a delivery started by any write, so they go under
// SUBSCRIPTION's grant. Before this the grant held no tree entry and both
// went through the peer's index, judged by nothing. A grant without the
// tree entry binds no marker and leaves a terminated subscription bound;
// control: the declared grant does both.
func TestEngineWritesUnderSubscriptionsGrant(t *testing.T) {
	for _, declared := range []bool{false, true} {
		cs := store.NewMemoryContentStore()
		li := store.NewMemoryLocationIndex()
		e := NewEngine(cs, li, nil)
		kp, _ := crypto.Generate()
		id, _ := kp.IdentityEntity()
		scope := NewHandler(nil).Manifest().InternalScope
		if !declared {
			scope = scope[:1] // the delivery entry alone
		}
		if _, err := peer.InstallHandlerGrant(kp, id, cs, li, handlerPattern, scope); err != nil {
			t.Fatal(err)
		}
		sub, _ := cs.Put(entity.Entity{Type: "test/subscription"})
		li.Set("system/subscription/s1", sub)

		marker := e.bindLostMarker("chain1", "s1", "delivery_failed", "system/inbox/n", 404, "not_found")
		e.terminateSubscription("s1", "test")
		_, stillBound := li.Get("system/subscription/s1")
		if declared {
			if marker.IsZero() || stillBound {
				t.Fatalf("control: the declared grant bound marker=%v and left the subscription bound=%v", !marker.IsZero(), stillBound)
			}
			continue
		}
		if !marker.IsZero() {
			t.Error("a grant without the tree entry bound a lost marker")
		}
		if !stillBound {
			t.Error("a grant without the tree entry removed the terminated subscription")
		}
	}
}
