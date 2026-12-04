package capability

import (
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// P-1 probe (PROPOSAL-POST-0.8.3.23 §1 P-1). Arch asked every seat to drive
// keystone's ill-typed-scope inputs against its own peer and report whether the
// grant fails open. Keystone's five generated peers answered 200 to a signed
// capability carrying `{operations: {include: ["*"], exclude: [7]}}` and
// `exclude: "delete"` (a text string, not an array), on each of operations,
// handlers and resources, at dispatch and through a delegation chain — the
// 0.8.2.21 sentinel shape reached through the TYPE of the value: an unreadable
// exclude carves out nothing (narrows nothing) and the include still grants.
//
// Until 0.8.3.24 go met this by failing the WHOLE token's decode on an ill-typed
// scope. That is fail-closed but too strict: it voids a readable sibling grant in
// the same token, and §5.6 is per grant pair (keystone G-5). Since 0.8.3.24 the
// grant decodes, is marked unreadable (types.GrantEntry.UnmarshalCBOR), and
// satisfies nothing (GrantReadable at every grant loop). Each case asserts that:
// the token decodes, the grant is unreadable, and both the op the include grants
// and the op the bad exclude meant to remove are denied. The control proves the
// harness reaches an allow with the same shape well-typed.
func TestP1_IllTypedScope_SatisfiesNothing(t *testing.T) {
	// A well-typed scope map, used for the two dimensions that are NOT under test
	// in a given case so the only variable is the ill-typed one.
	okScope := func() map[string]any {
		return map[string]any{"include": []any{"*"}}
	}
	// decode drives the real receive-boundary path: build the token entity's data
	// map, marshal it, and decode through CapabilityTokenDataFromEntity.
	decode := func(t *testing.T, operations, handlers, resources any) types.CapabilityTokenData {
		t.Helper()
		tokMap := map[string]any{
			"grants": []any{map[string]any{
				"handlers":   handlers,
				"resources":  resources,
				"operations": operations,
			}},
			"granter":    []byte{}, // shape-only; decode runs before chain checks
			"grantee":    []byte{},
			"created_at": uint64(0),
		}
		raw, err := cbor.Marshal(tokMap)
		if err != nil {
			t.Fatalf("marshal probe token: %v", err)
		}
		ent := entity.Entity{Type: types.TypeCapToken, Data: raw}
		tok, derr := types.CapabilityTokenDataFromEntity(ent)
		if derr != nil {
			t.Fatalf("token must decode — an unreadable grant is marked, not a decode error: %v", derr)
		}
		return tok
	}
	// deniesAll asserts the grant is unreadable and authorizes neither op.
	deniesAll := func(t *testing.T, tok types.CapabilityTokenData) {
		t.Helper()
		if len(tok.Grants) != 1 || tok.Grants[0].ShapeReadable() {
			t.Fatal("the grant must decode as unreadable")
		}
		pid := testPeerID
		for _, op := range []string{"get", "delete"} {
			if CheckPathPermission(op, "system/tree/x", tok, "system/tree", pid, pid) {
				t.Fatalf("FAIL-OPEN: an unreadable grant authorized %q", op)
			}
			if CheckPermission(types.ExecuteData{Operation: op}, tok, "system/tree", pid, pid) {
				t.Fatalf("FAIL-OPEN: an unreadable grant authorized %q at dispatch", op)
			}
		}
	}

	// exclude as a text string "delete" (keystone input 1) and as an array of a
	// non-string [7] (keystone input 2), on each of the three path/id dimensions.
	illExcludes := map[string]any{
		`exclude:"delete"`: "delete",
		`exclude:[7]`:      []any{7},
	}
	for _, dim := range []string{"operations", "handlers", "resources"} {
		for name, bad := range illExcludes {
			t.Run(dim+" "+name, func(t *testing.T) {
				ill := map[string]any{"include": []any{"*"}, "exclude": bad}
				operations, handlers, resources := okScope(), okScope(), okScope()
				switch dim {
				case "operations":
					operations = ill
				case "handlers":
					handlers = ill
				case "resources":
					resources = ill
				}
				deniesAll(t, decode(t, operations, handlers, resources))
			})
		}
	}

	// include that is not an array, and a whole scope that is not a map: both are
	// unreadable per scope_readable and both satisfy nothing.
	t.Run("include not an array", func(t *testing.T) {
		deniesAll(t, decode(t, map[string]any{"include": "notarray"}, okScope(), okScope()))
	})
	t.Run("scope not a map", func(t *testing.T) {
		deniesAll(t, decode(t, 7, okScope(), okScope()))
	})

	// Control: the SAME shape with a well-typed exclude decodes AND authorizes,
	// proving the cases above are rejected for the ill-typing and not because the
	// harness refuses everything.
	t.Run("control: well-typed exclude decodes and grants", func(t *testing.T) {
		operations := map[string]any{"include": []any{"*"}, "exclude": []any{"delete"}}
		raw, err := cbor.Marshal(map[string]any{
			"grants": []any{map[string]any{
				"handlers":   okScope(),
				"resources":  okScope(),
				"operations": operations,
			}},
			"granter":    []byte{},
			"grantee":    []byte{},
			"created_at": uint64(0),
		})
		if err != nil {
			t.Fatalf("marshal control token: %v", err)
		}
		capData, derr := types.CapabilityTokenDataFromEntity(entity.Entity{Type: types.TypeCapToken, Data: raw})
		if derr != nil {
			t.Fatalf("control token must decode: %v", derr)
		}
		pid := testPeerID
		// get is allowed (not excluded); the well-typed exclude denies delete.
		if !CheckPathPermission("get", "system/tree/x", capData, "system/tree", pid, pid) {
			t.Fatal("control: a well-typed grant must authorize the non-excluded op")
		}
		if CheckPathPermission("delete", "system/tree/x", capData, "system/tree", pid, pid) {
			t.Fatal("control: the well-typed exclude must deny delete")
		}
	})
}
