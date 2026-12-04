package capability

import (
	"encoding/hex"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestDeadEntryStillMatchesAndGrantsNothing pins 0.8.3.26 §6.2 `configure`
// (keystone F98, arch revision 15 ruling 1): an exact entry that has expired
// still matches, so a generous `default` is never reached, and it grants
// nothing.
func TestDeadEntryStillMatchesAndGrantsNothing(t *testing.T) {
	kp, _ := crypto.Generate()
	caller, _ := crypto.Generate()
	callerID, _ := caller.IdentityEntity()
	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
	bind := func(pattern string, e types.CapabilityPolicyEntryData) {
		t.Helper()
		ent, err := e.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cs.Put(ent); err != nil {
			t.Fatal(err)
		}
		if err := li.Set(PolicyPathPrefix+"/"+pattern, ent.ContentHash); err != nil {
			t.Fatal(err)
		}
	}
	all := []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"*"}},
		Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
	}}
	callerHex := hex.EncodeToString(callerID.ContentHash.Bytes())
	past := uint64(time.Now().Add(-time.Hour).UnixMilli())
	bind("default", types.CapabilityPolicyEntryData{PeerPattern: "default", Grants: all})
	bind(callerHex, types.CapabilityPolicyEntryData{PeerPattern: callerHex, Grants: all, ExpiresAt: &past})

	hctx := &handler.HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: kp.PeerID()}
	entry, ok, exact := NewHandler().lookupPolicy(hctx, callerID.ContentHash, caller.PeerID())
	if !ok || !exact {
		t.Fatalf("an expired exact entry must still match: ok=%v exact=%v (it fell through to default)", ok, exact)
	}
	if len(entry.Grants) != 0 {
		t.Fatalf("an expired entry grants %d entries, want none", len(entry.Grants))
	}
}
