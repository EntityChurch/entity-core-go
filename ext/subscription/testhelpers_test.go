package subscription

import (
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// registerTestSub registers d as subscribe would have armed it. A test that
// does not name a disclosure level gets `hashes`: these tests model a
// subscriber that may read what it watches. One that names no subscriber
// capability gets a live one, held in the engine's store with its issuance
// record, so delivery-time liveness passes.
func registerTestSub(t *testing.T, e *Engine, d types.SubscriptionData) {
	t.Helper()
	if d.Disclosure == "" {
		d.Disclosure = types.SubscriptionDisclosureHashes
	}
	if d.SubscriberCapability.IsZero() {
		d.SubscriberCapability = MintSubscriberCap(t, e.store, e.locationIndex, d.SubscriberIdentity, []string{"*"}, "get").ContentHash
	}
	e.Register(d)
}

// MintSubscriberCap mints the capability a subscriber carries into subscribe:
// a root by identity, `subscribe` on system/subscription over resources, and
// treeOps (get, list, …) on system/tree over the same resources. It is put in
// cs and, as the peer does for every root it issues (core -K K3), its issuance
// record is bound in li. Exported for the external integration tests.
func MintSubscriberCap(t *testing.T, cs store.ContentStore, li store.LocationIndex, identity hash.Hash, resources []string, treeOps ...string) entity.Entity {
	t.Helper()
	now := uint64(time.Now().UnixMilli())
	expires := now + 3600000
	grants := []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/subscription"}},
		Resources:  types.CapabilityScope{Include: resources},
		Operations: types.CapabilityScope{Include: []string{"subscribe", "unsubscribe"}},
	}}
	if len(treeOps) > 0 {
		grants = append(grants, types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: resources},
			Operations: types.CapabilityScope{Include: treeOps},
		})
	}
	ent, err := types.CapabilityTokenData{
		Grants:    grants,
		Granter:   types.SingleSigGranter(identity),
		Grantee:   identity,
		CreatedAt: now,
		ExpiresAt: &expires,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if cs != nil && li != nil {
		if err := capability.RecordIssuance(cs, li.Set, ent); err != nil {
			t.Fatal(err)
		}
	}
	return ent
}
