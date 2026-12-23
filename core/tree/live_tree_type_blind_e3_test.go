package tree

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestListingShowsAMarkerBinding is core -E E3: the live tree is type-blind,
// so a system/deletion-marker bound at a path is an ordinary binding, listed
// as any other. Until 2026-12-06 a listing dropped it while get returned it.
// Mutation: restore the listing's IsDeletionMarker filter → "gone" is absent.
func TestListingShowsAMarkerBinding(t *testing.T) {
	h, cs, li, pid, identity := filterHarness(t)
	live := makeEntity(t, "test/doc", "live")
	cs.Put(live)
	marker := types.CanonicalDeletionMarker()
	cs.Put(marker)
	li.Set("local/files/live", live.ContentHash)
	li.Set("local/files/gone", marker.ContentHash)

	getEntity, _ := types.GetRequestData{}.ToEntity()
	resp, err := h.Handle(context.Background(), &handler.Request{
		Path: "system/tree", Operation: "get", Params: getEntity,
		Context: &handler.HandlerContext{
			Origin: handler.OriginPeer, LocalPeerID: pid, Store: cs, LocationIndex: li,
			HandlerPattern:   "system/tree",
			CallerCapability: capWithExclude(identity, []string{"local/files/*"}, nil),
			Resource:         &types.ResourceTarget{Targets: []string{"local/files/"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != 200 {
		t.Fatalf("listing: status %d, want 200", resp.Status)
	}
	var l types.ListingData
	if err := ecf.Decode(resp.Result.Data, &l); err != nil {
		t.Fatal(err)
	}
	if _, ok := l.Entries["gone"]; !ok {
		t.Errorf("a marker-bound path is missing from the listing (entries=%v): the live tree reads no entity's type", keysOf(l.Entries))
	}
	if _, ok := l.Entries["live"]; !ok || l.Count != 2 {
		t.Errorf("listing: entries=%v count=%d, want both, count 2", keysOf(l.Entries), l.Count)
	}
}
