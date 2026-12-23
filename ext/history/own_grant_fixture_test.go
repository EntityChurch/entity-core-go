package history

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// historyGrant binds HISTORY's declared grant on a fixture with no identity
// wired (OwnCodeContext verifies no signature there, as dispatch skips it):
// the recorder writes under it (core -C Am. 8 §14), and a fixture without it
// records nothing. On a peer it is installed and signed at start.
func historyGrant(t testing.TB, cs store.ContentStore, li store.LocationIndex) {
	t.Helper()
	grant, err := types.CapabilityTokenData{Grants: NewHandler(nil, nil).Manifest().InternalScope}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	cs.Put(grant)
	if err := li.Set(handler.GrantPath(handlerPattern), grant.ContentHash); err != nil {
		t.Fatal(err)
	}
}

// TestRecorderWritesUnderHistorysGrant — row 64 arm (d) at the recorder
// (core -C Am. 8 §14): it runs on every tree write, a sync's included, so
// it writes under HISTORY's grant. Before this HISTORY declared no grant and
// the recorder wrote through the peer's index, judged by nothing. A grant
// that does not cover the head pointers records nothing; control: the
// declared grant records.
func TestRecorderWritesUnderHistorysGrant(t *testing.T) {
	for _, declared := range []bool{false, true} {
		recorder, cs, nli := setupRecorder(t)
		nsli := store.NewNamespacedIndex(nli, testPeerID)
		if !declared {
			narrow, _ := types.CapabilityTokenData{Grants: []types.GrantEntry{{
				Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
				Operations: types.CapabilityScope{Include: []string{"put"}},
				Resources:  types.CapabilityScope{Include: []string{"system/history/other/*"}},
			}}}.ToEntity()
			cs.Put(narrow)
			nsli.Set(handler.GrantPath(handlerPattern), narrow.ContentHash)
		}
		putConfig(t, nli, cs, "all", types.HistoryConfigData{Pattern: "*", Enabled: true})
		recorder.Load()
		path := "/" + testPeerID + "/docs/report"
		h1, _ := cs.Put(makeTestEntity(t, "test/doc", "v1"))
		nli.Set(path, h1)
		_, recorded := nsli.Get(headPointerPath(path))
		if declared && !recorded {
			t.Fatal("control: the declared grant recorded nothing")
		}
		if !declared && recorded {
			t.Fatal("a grant that does not cover the head pointers recorded the transition")
		}
	}
}
