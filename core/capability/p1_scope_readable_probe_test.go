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
// Go cannot reach that fail-open, and this test is the proof arch asked for.
// CapabilityScope is `{Include, Exclude []string}` and the decoder is
// fxamacker's strict mode (core/ecf), so an exclude that is a text string or an
// array of ints is an UnmarshalTypeError at the receive boundary: the whole
// capability fails to decode, and every authority site maps that decode error to
// capability_denied (core/protocol/auth.go VerifyRequest step 4;
// delegation.go / chainbundle.go / revoked.go on the chain path). The ill-typed
// value is unrepresentable in the typed model, so there is no "drop the entry and
// keep the include" path to fail open through. The spec text (scope_readable)
// still lands at the fold; go needs no code change, and this test locks that in.
//
// Each case asserts the DECODE boundary rejects the bytes. The control proves the
// bytes are otherwise a grant that WOULD authorize — i.e. the harness drives a
// real "200 but for the ill-typing", so a decoder that silently dropped the bad
// exclude would be caught here, not papered over.
func TestP1_IllTypedScope_FailsClosedAtDecodeBoundary(t *testing.T) {
	// A well-typed scope map, used for the two dimensions that are NOT under test
	// in a given case so the only variable is the ill-typed one.
	okScope := func() map[string]any {
		return map[string]any{"include": []any{"*"}}
	}
	// decode drives the real receive-boundary path: build the token entity's data
	// map, marshal it, and decode through CapabilityTokenDataFromEntity.
	decode := func(t *testing.T, operations, handlers, resources any) error {
		t.Helper()
		tok := map[string]any{
			"grants": []any{map[string]any{
				"handlers":   handlers,
				"resources":  resources,
				"operations": operations,
			}},
			"granter":    []byte{}, // shape-only; decode runs before chain checks
			"grantee":    []byte{},
			"created_at": uint64(0),
		}
		raw, err := cbor.Marshal(tok)
		if err != nil {
			t.Fatalf("marshal probe token: %v", err)
		}
		ent := entity.Entity{Type: types.TypeCapToken, Data: raw}
		_, derr := types.CapabilityTokenDataFromEntity(ent)
		return derr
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
				if err := decode(t, operations, handlers, resources); err == nil {
					t.Fatalf("%s %s: ill-typed exclude decoded without error — a scope the "+
						"verifier cannot read must satisfy nothing (P-1 fail-open)", dim, name)
				}
			})
		}
	}

	// include that is not an array, and a whole scope that is not a map: both are
	// unreadable per scope_readable and both must be rejected at decode.
	t.Run("include not an array", func(t *testing.T) {
		if err := decode(t, map[string]any{"include": "notarray"}, okScope(), okScope()); err == nil {
			t.Fatal("non-array include must fail to decode (P-1 unreadable scope)")
		}
	})
	t.Run("scope not a map", func(t *testing.T) {
		if err := decode(t, 7, okScope(), okScope()); err == nil {
			t.Fatal("non-map scope dimension must fail to decode (P-1 unreadable scope)")
		}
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
