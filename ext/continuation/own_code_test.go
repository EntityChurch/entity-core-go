package continuation

import (
	"context"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// installOwnGrant binds CONTINUATION's grant on a fixture with no peer, as a
// peer installs it at start. With no identity wired, OwnCode verifies no
// signature, as dispatch skips it there too.
func installOwnGrant(t testing.TB, cs store.ContentStore, li store.LocationIndex, scope []types.GrantEntry) {
	t.Helper()
	grant, err := types.CapabilityTokenData{Grants: scope}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.Put(grant); err != nil {
		t.Fatal(err)
	}
	if err := li.Set(handler.GrantPath(handlerPattern), grant.ContentHash); err != nil {
		t.Fatal(err)
	}
}

// TestMarkerCollectionIsContinuationsOwnCode: collecting expired chain-error
// markers is CONTINUATION's own code, whatever request it rides, so each
// unbind is judged against CONTINUATION's grant (core -C Am. 8 §14;
// binding-admits §23.6, arch -11-o §1.1). A grant that does not reach the
// marker root collects nothing; CONTINUATION's declared grant collects. Until
// 2026-12-11 the sweep unbound through the request's index, unjudged.
// Mutation: pass hctx.LocationIndex to maybeCollectMarkersAt instead of the
// own-code index → the narrow grant collects, red.
func TestMarkerCollectionIsContinuationsOwnCode(t *testing.T) {
	narrow := []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Operations: types.CapabilityScope{Include: []string{"put"}},
		Resources:  types.CapabilityScope{Include: []string{"system/continuation/*"}},
	}}
	for _, c := range []struct {
		name    string
		scope   []types.GrantEntry
		collect bool
	}{
		{"a grant not reaching the markers", narrow, false},
		{"CONTINUATION's declared grant", NewHandler().Manifest().InternalScope, true},
	} {
		cs := store.NewMemoryContentStore()
		li := store.NewMemoryLocationIndex()
		installOwnGrant(t, cs, li, c.scope)
		path := bindMarker(t, cs, li, "chain-own", uint64(time.Now().UnixMilli())-2*DefaultMarkerRetentionMs)
		h := NewHandler()
		h.maybeCollectMarkers(&handler.HandlerContext{Store: cs, LocationIndex: li})
		if _, held := li.Get(path); held == c.collect {
			t.Errorf("%s: the expired marker is still bound: %v, want %v", c.name, held, !c.collect)
		}
	}
}

// TestJoinSweepIsContinuationsOwnCode: a request that reaches advance sweeps
// the joins it did not name (STANDING-MODEL §4), and that sweep is
// CONTINUATION's own code: the reaped round's marker and reset are judged
// against CONTINUATION's grant (core -C Am. 8 §14; binding-admits §23.6, arch
// -11-o §1.1), never made on the authority of the request it rides. With no
// grant the expired round is left as it is; with the declared grant it is
// reaped. Until 2026-12-11 the sweep wrote through the request's context.
// Mutation: sweep with hctx, not ownCodeContext(hctx) → the ungranted sweep
// reaps, red.
func TestJoinSweepIsContinuationsOwnCode(t *testing.T) {
	for _, granted := range []bool{false, true} {
		h := NewHandler()
		hctx := newTestContext()
		if granted {
			installOwnGrant(t, hctx.Store, hctx.LocationIndex, h.Manifest().InternalScope)
		}
		deadline := uint64(50)
		const joinPath = "system/inbox/join-swept"
		storeJoin(t, hctx, joinPath, types.ContinuationJoinData{
			Expected:             []string{"a", "b"},
			Target:               "system/tree",
			Operation:            "put",
			DispatchCapability:   testCapHash(t, hctx.Store),
			CompletionDeadlineMs: &deadline,
			OnIncomplete:         types.JoinOnIncompleteAbandon,
		})
		if _, err := h.Handle(context.Background(), makeAdvanceRequest(t, hctx, joinPath+"/a", 200, "a")); err != nil {
			t.Fatal(err)
		}
		backdateJoinRound(t, hctx, joinPath, 5_000)

		// Another caller's advance, at a path that names no join: it rides the
		// sweep, and the sweep reaps the expired round of joinPath.
		h.mu.Lock()
		h.lastJoinSweep = time.Time{}
		h.mu.Unlock()
		if _, err := h.Handle(context.Background(), makeAdvanceRequest(t, hctx, "system/inbox/elsewhere", 200, "x")); err != nil {
			t.Fatal(err)
		}
		_, held := loadJoin(t, hctx, joinPath).Received["a"]
		reaped := len(lostMarkers(hctx)) == 1 && !held
		if reaped != granted {
			t.Errorf("granted %v: the sweep reaped the expired round: %v (markers %v, slot a held %v)", granted, reaped, lostMarkerReasons(hctx), held)
		}
	}
}
