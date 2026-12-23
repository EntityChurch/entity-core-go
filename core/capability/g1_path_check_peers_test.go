package capability

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestCheckPathPermission_AGrantScopedAwayFromThisPeerAuthorizesNoPath is
// core -G G1 and its row G-4: check_path_permission matches a grant's peers
// against the local peer, in the same grant as handlers, operations and
// resources. A path check touches this peer's tree, so the peer under test is
// local_peer_id; absent peers is the default {include: [local]}, not a skip.
//
// Grant A covers app/* except app/secret at this peer; grant B covers
// app/secret alone, scoped to Q. Before G1 the loop never read peers, so B
// admitted app/secret here: listed, extracted and merged into, though a get
// naming it was refused at dispatch (check_permission reads all four).
func TestCheckPathPermission_AGrantScopedAwayFromThisPeerAuthorizesNoPath(t *testing.T) {
	kp, _ := crypto.Generate()
	pid := kp.PeerID()
	qkp, _ := crypto.Generate()
	q := string(qkp.PeerID())
	tree := types.CapabilityScope{Include: []string{"system/tree"}}
	ops := types.CapabilityScope{Include: []string{"get", "put"}}
	a := types.GrantEntry{Handlers: tree, Operations: ops, Resources: types.CapabilityScope{Include: []string{"app/*"}, Exclude: []string{"app/secret"}}}
	b := func(peers *types.CapabilityScope) types.GrantEntry {
		return types.GrantEntry{Handlers: tree, Operations: ops, Resources: types.CapabilityScope{Include: []string{"app/secret"}}, Peers: peers}
	}
	for _, tc := range []struct {
		name     string
		peers    *types.CapabilityScope
		admitted bool
	}{
		{"B scoped to Q", &types.CapabilityScope{Include: []string{q}}, false},
		{"B excludes this peer", &types.CapabilityScope{Include: []string{"*"}, Exclude: []string{string(pid)}}, false},
		{"control: B peers absent", nil, true},
		{"control: B peers *", &types.CapabilityScope{Include: []string{"*"}}, true},
		{"control: B names this peer", &types.CapabilityScope{Include: []string{string(pid)}}, true},
	} {
		tok := types.CapabilityTokenData{Grants: []types.GrantEntry{a, b(tc.peers)}, CreatedAt: FreshnessNow() - 1000}
		if !CheckPathPermission("get", "app/public", tok, "system/tree", pid, pid) {
			t.Errorf("%s: grant A's app/public is not admitted", tc.name)
		}
		for _, op := range []string{"get", "put"} {
			if got := CheckPathPermission(op, "app/secret", tok, "system/tree", pid, pid); got != tc.admitted {
				t.Errorf("%s: %s app/secret admitted = %v, want %v (grant B alone covers it)", tc.name, op, got, tc.admitted)
			}
			// The listing filter and every extension reach it through row 1.
			if got := CheckCallerPath(op, "app/secret", tok, tok, "system/tree", pid, pid); got != tc.admitted {
				t.Errorf("%s: check_caller_path %s app/secret = %v, want %v", tc.name, op, got, tc.admitted)
			}
		}
	}
}

// TestCheckPathPermission_RowTwoHandlerGrantScopedAwayIsDenied is G-4 as -G
// §6 states it: row 2, a handler's own grant whose only grant covering the
// path is scoped to another peer, touches none of this peer's paths (§6.8:
// the executing handler's grant is the gate, on all four dimensions).
func TestCheckPathPermission_RowTwoHandlerGrantScopedAwayIsDenied(t *testing.T) {
	kp, _ := crypto.Generate()
	pid := kp.PeerID()
	qkp, _ := crypto.Generate()
	grant := func(peers *types.CapabilityScope) types.CapabilityTokenData {
		return types.CapabilityTokenData{Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"app/h"}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
			Resources:  types.CapabilityScope{Include: []string{"data/*"}},
			Peers:      peers,
		}}}
	}
	if CheckPathPermission("get", "data/x", grant(&types.CapabilityScope{Include: []string{string(qkp.PeerID())}}), "app/h", pid, pid) {
		t.Error("a handler grant scoped to Q authorized data/x at this peer; want DENY")
	}
	if !CheckPathPermission("get", "data/x", grant(nil), "app/h", pid, pid) {
		t.Error("control: the same grant with peers absent is denied; want ALLOW")
	}
}
