package subscription

import (
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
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

// signHeld signs c as its granter kp (whose identity is granterID) and binds
// the signature at its invariant pointer (core §3.5), with the identity, as
// subscribe keeps a carried chain (KeepCapability) and as a peer holds a root
// it issued. A loading engine re-verifies a stored subscriber capability from
// exactly these (A-67 DRAFT 3 Amendment 2 §14.1).
func signHeld(t *testing.T, cs store.ContentStore, li store.LocationIndex, kp crypto.Keypair, granterID, c entity.Entity) {
	t.Helper()
	sig, err := types.SignatureData{
		Target: c.ContentHash, Signer: granterID.ContentHash, Signature: kp.Sign(c.ContentHash.Bytes()),
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []entity.Entity{c, granterID, sig} {
		if _, err := cs.Put(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := li.Set(types.InvariantSignaturePath(string(kp.PeerID()), c.ContentHash), sig.ContentHash); err != nil {
		t.Fatal(err)
	}
}

// setupSigningEngine is setupEngine with the local keypair, for tests that
// restart an engine over records whose capabilities must verify.
func setupSigningEngine(t *testing.T) (store.ContentStore, store.LocationIndex, crypto.Keypair, entity.Entity) {
	t.Helper()
	engine, kp, identity := setupTestEngine(t)
	return engine.store, engine.locationIndex, kp, identity
}
