package role

import (
	"encoding/hex"
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestRoleDerivedRootNamesASeamOnlyForNamedParties pins core rev 10 §7's
// mint-side half on ROLE. A role-derived cap is a ROOT (Role v2.0 PR-1), and
// RL2 only asks that the derived grants attenuate the assigner's cap — which a
// floor `*` does for system/validate/clock. So on an open-access peer a
// stranger could define a role naming a seam and assign it to itself. A root
// this peer mints names a seam only when the author and the grantee are each
// this peer or a key an exact-match policy entry names. A delegation (parent
// set) roots at the role-derived cap and is left as it is.
//
// Mutation witness: removing the strip in issueRoleDerivedCap reddens the
// stranger arm.
func TestRoleDerivedRootNamesASeamOnlyForNamedParties(t *testing.T) {
	kp, _ := crypto.Generate()
	local, _ := kp.IdentityEntity()
	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
	_, _ = cs.Put(local)

	grants := []types.GrantEntry{
		{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}, Resources: types.CapabilityScope{Include: []string{"*"}}, Operations: types.CapabilityScope{Include: []string{"get"}}},
		{Handlers: types.CapabilityScope{Include: []string{capability.SeamsPrefix + "clock"}}, Resources: types.CapabilityScope{Include: []string{"*"}}, Operations: types.CapabilityScope{Include: []string{"*"}}},
	}
	issue := func(author, grantee hash.Hash) types.CapabilityTokenData {
		t.Helper()
		hctx := &handler.HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: kp.PeerID(), AuthorHash: author}
		c, err := issueRoleDerivedCap(hctx, kp, local, "ctx", grantee, grants, hash.Hash{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		e, _ := cs.Get(c.CapHash)
		d, err := types.CapabilityTokenDataFromEntity(e)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	strangerKP, _ := crypto.Generate()
	stranger, _ := strangerKP.IdentityEntity()
	d := issue(stranger.ContentHash, stranger.ContentHash)
	if capability.RootNamesSeams(d) {
		t.Fatal("a stranger assigned itself a role naming system/validate/clock and the role-derived root names the seam (rev 10 §7)")
	}
	if len(d.Grants) != 1 {
		t.Fatalf("only the seam entry should go: %d entries left", len(d.Grants))
	}

	namedKP, _ := crypto.Generate()
	named, _ := namedKP.IdentityEntity()
	p := hex.EncodeToString(named.ContentHash.Bytes())
	entry, _ := types.CapabilityPolicyEntryData{PeerPattern: p, Grants: grants}.ToEntity()
	eh, _ := cs.Put(entry)
	_ = li.Set("system/capability/policy/"+p, eh)

	if capability.RootNamesSeams(issue(stranger.ContentHash, named.ContentHash)) {
		t.Fatal("a stranger assigning a named key a seam-naming role kept the seam — the assigner chose it, and the operator did not name the assigner")
	}
	if !capability.RootNamesSeams(issue(local.ContentHash, named.ContentHash)) {
		t.Fatal("this peer assigning an operator-named key a seam-naming role lost the seam")
	}
}
