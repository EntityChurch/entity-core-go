package capability

import (
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/types"
)

func constrainedTreeGet(t *testing.T, resource string, constraints map[string]any) types.GrantEntry {
	t.Helper()
	g := types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{resource}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
	}
	if constraints != nil {
		raw, err := ecf.Encode(constraints)
		if err != nil {
			t.Fatal(err)
		}
		g.Constraints = cbor.RawMessage(raw)
	}
	return g
}

// TestF8CheckPathPermissionSkipsAnEntryItsHandlerCannotEnforce pins -41-C F8
// at check_path_permission (§6.3; every listing reaches it through
// check_caller_path): an entry whose `constraints` carry a key the target
// handler does not declare is unreadable for it and skipped. Before, the path
// check read no constraints, so the constrained entry authorized P at the path
// level while dispatch refused it, and a listing showed P.
func TestF8CheckPathPermissionSkipsAnEntryItsHandlerCannotEnforce(t *testing.T) {
	pid := testPeerID
	constrained := types.CapabilityTokenData{Grants: []types.GrantEntry{
		constrainedTreeGet(t, "app/p/*", map[string]any{"k": 1}),
	}}
	if CheckPathPermission("get", "app/p/x", constrained, "system/tree", pid, pid) {
		t.Fatal("an entry carrying a constraint the tree handler does not declare authorized the path")
	}
	if !CheckPathPermission("get", "app/p/x", constrained, "system/tree", pid, pid, "k") {
		t.Fatal("a declared constraint key made the entry unreadable")
	}
	// The listing arm: beside it, an unconstrained entry that covers the
	// prefix and not P. The prefix is listed; P is not.
	both := types.CapabilityTokenData{Grants: []types.GrantEntry{
		constrainedTreeGet(t, "app/p/*", map[string]any{"k": 1}),
		constrainedTreeGet(t, "app/q/*", nil),
	}}
	if CheckPathPermission("get", "app/p/x", both, "system/tree", pid, pid) {
		t.Fatal("P was covered through the unreadable entry")
	}
	if !CheckPathPermission("get", "app/q/y", both, "system/tree", pid, pid) {
		t.Fatal("the readable sibling stopped authorizing: a skipped entry must take nothing from its siblings")
	}
	// Null constraints declare nothing to enforce.
	null := types.CapabilityTokenData{Grants: []types.GrantEntry{constrainedTreeGet(t, "app/p/*", nil)}}
	null.Grants[0].Constraints = cbor.RawMessage{0xf6}
	if !CheckPathPermission("get", "app/p/x", null, "system/tree", pid, pid) {
		t.Fatal("constraints: null was read as a constraint")
	}
	// check_caller_path carries it to both the principal and the ceiling.
	if CheckCallerPath("get", "app/p/x", constrained, types.CapabilityTokenData{Grants: []types.GrantEntry{constrainedTreeGet(t, "/*/*", nil)}}, "system/tree", pid, pid) {
		t.Fatal("check_caller_path admitted through the unreadable entry")
	}
}

// TestF8PreflightAgainstAHandlerThisPeerDoesNotHoldFailsClosed pins F8's new
// arm (DRAFT 3): at check_grant_covers and the outbound sub-dispatch gate a
// handler on another peer declares nothing here, so an entry carrying
// `constraints` is unreadable and the pre-flight denies. Before, those
// checks read no constraints at all.
func TestF8PreflightAgainstAHandlerThisPeerDoesNotHoldFailsClosed(t *testing.T) {
	pid := testPeerID
	g := constrainedTreeGet(t, "/*/*", map[string]any{"k": 1})
	cap := types.CapabilityTokenData{Grants: []types.GrantEntry{g}}
	exec := types.ExecuteData{Operation: "get", Resource: &types.ResourceTarget{Targets: []string{"app/x"}}}
	if CheckPermissionRelaxPeersForHandler(exec, cap, "system/tree", pid, pid, true, nil) {
		t.Fatal("the outbound pre-flight admitted a constrained entry for a handler this peer does not hold")
	}
	if CheckPermissionForHandler(exec, cap, "system/tree", pid, pid, nil) {
		t.Fatal("check_grant_covers admitted a constrained entry for a handler that declares none")
	}
	if !CheckPermissionForHandler(exec, cap, "system/tree", pid, pid, []string{"k"}) {
		t.Fatal("a declared key denied")
	}
	g.Constraints = nil
	if !CheckPermissionRelaxPeersForHandler(exec, types.CapabilityTokenData{Grants: []types.GrantEntry{g}}, "system/tree", pid, pid, true, nil) {
		t.Fatal("control: the same entry with no constraints must pass")
	}
}
