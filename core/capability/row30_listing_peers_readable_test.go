package capability

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestCheckPathPermission_AnUnreadablePeersGrantAdmitsNoPath is §3.6 rule 2
// at the listing filter (0.8.4.3: an unreadable grant satisfies no check that
// decides authority, check_path_permission and every listing included).
// Grant A covers app/* except app/secret; grant B covers app/secret alone and
// its peers holds a value that is not a peer-id, in include or in exclude. B
// admits nothing, so app/secret is not admitted, and a listing that filters
// through this does not show it. Control: with B's peers readable ("*"), B
// admits it, so the refusal is the rule's. Rust's listing admitted it until
// its kernel read peers in that loop (arch -06-k row 30); on the wire a child
// carrying B fails its link (§5.6 grant_subset), so the row lives here.
func TestCheckPathPermission_AnUnreadablePeersGrantAdmitsNoPath(t *testing.T) {
	kp, _ := crypto.Generate()
	pid := kp.PeerID()
	tree := types.CapabilityScope{Include: []string{"system/tree"}}
	get := types.CapabilityScope{Include: []string{"get"}}
	a := types.GrantEntry{Handlers: tree, Operations: get, Resources: types.CapabilityScope{Include: []string{"app/*"}, Exclude: []string{"app/secret"}}}
	b := func(peers types.CapabilityScope) types.GrantEntry {
		return types.GrantEntry{Handlers: tree, Operations: get, Resources: types.CapabilityScope{Include: []string{"app/secret"}}, Peers: &peers}
	}
	for _, tc := range []struct {
		name     string
		peers    types.CapabilityScope
		admitted bool
	}{
		{"include holds a non-peer-id", types.CapabilityScope{Include: []string{"not-a-peer"}}, false},
		{"exclude holds a non-peer-id", types.CapabilityScope{Include: []string{"*"}, Exclude: []string{"not-a-peer"}}, false},
		{"control: *", types.CapabilityScope{Include: []string{"*"}}, true},
	} {
		tok := types.CapabilityTokenData{Grants: []types.GrantEntry{a, b(tc.peers)}, CreatedAt: FreshnessNow() - 1000}
		if !CheckPathPermission("get", "app/public", tok, "system/tree", pid, pid) {
			t.Errorf("%s: grant A's child app/public is not admitted", tc.name)
		}
		if got := CheckPathPermission("get", "app/secret", tok, "system/tree", pid, pid); got != tc.admitted {
			t.Errorf("%s: app/secret admitted = %v, want %v (grant B alone covers it)", tc.name, got, tc.admitted)
		}
	}
}
