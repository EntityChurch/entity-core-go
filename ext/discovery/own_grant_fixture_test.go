package discovery

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// discoveryGrant installs a DISCOVERY grant with scope, signed as a peer
// installs one at start, and returns the binder for that peer.
func discoveryGrant(t testing.TB, cs store.ContentStore, li store.LocationIndex, scope []types.GrantEntry) *PeerBinder {
	t.Helper()
	kp, _ := crypto.Generate()
	id, _ := kp.IdentityEntity()
	if _, err := peer.InstallHandlerGrant(kp, id, cs, li, HandlerPattern, scope); err != nil {
		t.Fatal(err)
	}
	return NewPeerBinder(cs, li).ForPeer(cs, li, kp.PeerID(), id.ContentHash)
}

// TestBinderWritesUnderDiscoverysGrant — row 64 arm (d) at the binder
// (core -C Am. 8 §14): candidates are bound on announcements other hosts
// make and reaped on a timer, so both are DISCOVERY's own code, under its
// grant. Before this the grant held no tree entry and both went through the
// peer's index, judged by nothing, and a failed reap was dropped. A grant
// without the tree entry binds nothing and its reap is an error; control:
// the declared grant binds and reaps.
func TestBinderWritesUnderDiscoverysGrant(t *testing.T) {
	for _, declared := range []bool{false, true} {
		cs, li := store.NewMemoryContentStore(), store.NewMemoryLocationIndex()
		scope := NewHandler().Manifest().InternalScope
		if !declared {
			scope = scope[:1]
		}
		b := discoveryGrant(t, cs, li, scope)
		ent, _ := entity.NewEntity("test/candidate", nil)
		path := types.CandidateStoragePath("mdns", ent.ContentHash)
		bindErr := b.Bind(path, ent)
		if declared {
			if bindErr != nil {
				t.Fatalf("control: the declared grant refused the bind: %v", bindErr)
			}
			if err := b.Reap(path, ent.ContentHash); err != nil {
				t.Fatalf("control: the declared grant refused the reap: %v", err)
			}
			if _, ok := li.Get(path); ok {
				t.Fatal("control: the reap left the candidate bound")
			}
			continue
		}
		if bindErr == nil {
			t.Error("a grant without the tree entry bound a candidate")
		}
		li.Set(path, ent.ContentHash)
		if err := b.Reap(path, ent.ContentHash); err == nil {
			t.Error("a grant without the tree entry: the refused reap answered nil")
		}
		if _, ok := li.Get(path); !ok {
			t.Error("a grant without the tree entry reaped the candidate")
		}
	}
}
