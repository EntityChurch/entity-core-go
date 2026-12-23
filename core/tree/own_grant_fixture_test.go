package tree

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// installTreeGrant binds the tree handler's own-code grant on a fixture with
// no peer: the tracker writes under it (core -C Am. 8 §14), and on a peer
// createHandlerGrants installs and signs it at start. The tracker here has no
// identity, so OwnCode verifies no signature, as dispatch skips it there too.
func installTreeGrant(t testing.TB, cs store.ContentStore, li store.LocationIndex) {
	t.Helper()
	grant, err := types.CapabilityTokenData{Grants: OwnCodeScope()}.ToEntity()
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

// installSignedTreeGrant is installTreeGrant for a tracker that knows its
// identity (SetLocalPeerID): the grant is a root kp signs, recorded and with
// its signature at the invariant pointer, as peer.InstallHandlerGrant binds it.
func installSignedTreeGrant(t testing.TB, cs store.ContentStore, li store.LocationIndex, kp crypto.Keypair) {
	t.Helper()
	id, err := kp.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	grant, err := types.CapabilityTokenData{
		Grants:    OwnCodeScope(),
		Granter:   types.SingleSigGranter(id.ContentHash),
		Grantee:   id.ContentHash,
		CreatedAt: capability.FreshnessNow(),
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := types.SignatureData{Target: grant.ContentHash, Signer: id.ContentHash, Signature: kp.Sign(grant.ContentHash.Bytes())}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []entity.Entity{id, grant, sig} {
		if _, err := cs.Put(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := capability.RecordIssuance(cs, li.Set, grant); err != nil {
		t.Fatal(err)
	}
	for path, h := range map[string]hash.Hash{
		handler.GrantPath(handlerPattern):           grant.ContentHash,
		types.LocalSignaturePath(grant.ContentHash): sig.ContentHash,
	} {
		if err := li.Set(path, h); err != nil {
			t.Fatal(err)
		}
	}
}

// TestRootTracker_WritesTheRootsUnderTheTreeHandlersGrant: the tracker is the
// tree handler's own code (TREE §3.4's structural summary consumer, a hook on
// every write; binding-admits §23.6, arch -11-o §1.1), so its root writes are
// judged against that handler's grant. With no grant it writes nothing; with
// the declared one it writes a prefix's root and "/"'s, which is bound at
// system/tree/root itself. Until 2026-12-11 it wrote through the index
// unjudged.
// Mutation: write through the index, not ownIndex → the ungranted tracker
// writes a root, red. Drop system/tree/root from OwnCodeScope → no "/" root, red.
func TestRootTracker_WritesTheRootsUnderTheTreeHandlersGrant(t *testing.T) {
	for _, granted := range []bool{false, true} {
		cs := store.NewMemoryContentStore()
		events := make(chan store.TreeChangeEvent, 64)
		done := make(chan struct{})
		notifying := store.NewNotifyingLocationIndex(store.NewMemoryLocationIndex(), events, done)
		kp, _ := crypto.Generate()
		pid := kp.PeerID()
		li := store.NewNamespacedIndex(notifying, string(pid))
		tracker := NewRootTracker(cs, string(pid), nil)
		tracker.SetLocationIndex(li)
		notifying.AddNamedSyncHook("root-tracker", tracker.OnTreeChange)
		if granted {
			installTreeGrant(t, cs, li)
		}
		e := makeEntity(t, "test/b", "v1")
		cs.Put(e)
		li.Set("project/a", e.ContentHash)
		writeTrackingConfig(t, cs, li, "project", "project/", true)
		writeTrackingConfig(t, cs, li, "all", "/", true)
		for _, prefix := range []string{"project/", "/"} {
			_, wrote := li.Get(rootPathFor(prefix, pid))
			if wrote != granted {
				t.Errorf("granted %v: the tracker wrote %s's root: %v", granted, prefix, wrote)
			}
		}
		close(done)
	}
}
