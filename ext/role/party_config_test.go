package role

import (
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/store"
)

// TestRoleAssignmentIsPartyConfiguration pins core rev 9 S-9's configuration
// tier for EXTENSION-ROLE: a key a role assignment names holds authority
// here, so its revocation is kept (bound), never left to the evictable cache;
// and binding an assignment names its key, so a cached revocation is bound.
func TestRoleAssignmentIsPartyConfiguration(t *testing.T) {
	local, _ := crypto.Generate()
	kp, _ := crypto.Generate()
	id, _ := kp.IdentityEntity()
	other, _ := crypto.Generate()
	oid, _ := other.IdentityEntity()
	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(local.PeerID()))
	if capability.KeyHoldsAuthority(cs, li, id.ContentHash) {
		t.Fatal("precondition: nothing names the key")
	}
	a, _ := entity.NewEntity("system/role/assignment", cbor.RawMessage{0xa0})
	_, _ = cs.Put(a)
	path := AssignmentPath("org/team", id.ContentHash, "editor")
	if err := li.Set(path, a.ContentHash); err != nil {
		t.Fatal(err)
	}
	if !capability.KeyHoldsAuthority(cs, li, id.ContentHash) {
		t.Error("a key a role assignment names holds authority here; its revocation is the configuration tier")
	}
	if capability.KeyHoldsAuthority(cs, li, oid.ContentHash) {
		t.Error("an assignment names only its own assignee")
	}
	keys := capability.KeysGainingAuthority(cs, path, string(local.PeerID()), a.ContentHash)
	if len(keys) != 1 || keys[0] != id.ContentHash {
		t.Errorf("binding an assignment names its assignee; got %v", keys)
	}
}
