package query

import (
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/types"
)

// P-1 class at the constraints field (PROPOSAL-POST-0.8.3.23 §1 P-1, found at go
// while probing P-1). `constraints`/`allowances` are raw CBOR in the signed
// GrantEntry, so an ill-typed one survives the receive boundary the typed scope
// dimensions reject. An unreadable NARROWING field must deny, not silently widen:
// the earlier skip let a non-map constraints drop a type_scope restriction and
// leak every type. A received capability is signed and is not repaired.
func TestConstraints_UnreadableFailsClosed(t *testing.T) {
	// A grant whose author restricted type_scope to app/user, but whose
	// constraints bytes are a bare integer (non-map): unreadable narrowing.
	badConstraints, _ := cbor.Marshal(7)
	deniedGrant := &types.GrantEntry{
		Handlers:    types.CapabilityScope{Include: []string{"system/query"}},
		Resources:   types.CapabilityScope{Include: []string{"*"}},
		Operations:  types.CapabilityScope{Include: []string{"find", "count"}},
		Constraints: cbor.RawMessage(badConstraints),
	}

	t.Run("restricted type leaks without the fail-closed", func(t *testing.T) {
		env := newTestEnv(t)
		env.put(t, "app/users/alice", makeEntity(t, "app/user", userData{Name: "Alice"}))
		env.put(t, "app/orders/1", makeEntity(t, "app/order", orderData{Item: "Widget"}))

		result, status := env.findWithGrant(t, types.QueryExpressionData{TypeFilter: "app/order"}, deniedGrant)
		if status != 403 {
			t.Fatalf("unreadable constraints must deny (403), got status=%d total=%d — "+
				"a verifier that cannot read the narrowing must not grant what it cannot see", status, result.Total)
		}
	})

	// Control: the SAME restriction, well-typed, still works — proving the denial
	// above is for the ill-typing, not a deny-everything regression.
	t.Run("control: well-typed constraints still authorize", func(t *testing.T) {
		env := newTestEnv(t)
		env.put(t, "app/users/alice", makeEntity(t, "app/user", userData{Name: "Alice"}))
		env.put(t, "app/orders/1", makeEntity(t, "app/order", orderData{Item: "Widget"}))

		okGrant := &types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"system/query"}},
			Resources:  types.CapabilityScope{Include: []string{"*"}},
			Operations: types.CapabilityScope{Include: []string{"find", "count"}},
			Constraints: encodeCBOR(t, types.QueryConstraintsData{
				TypeScope: &types.CapabilityScope{Include: []string{"app/user"}},
			}),
		}
		result, status := env.findWithGrant(t, types.QueryExpressionData{TypeFilter: "app/user"}, okGrant)
		if status != 200 || result.Total != 1 {
			t.Fatalf("well-typed constraint must authorize app/user: status=%d total=%d", status, result.Total)
		}
	})

	// Allowances that are not a map are absent in every key (core -P DRAFT 4
	// Am. 1): the narrowest reading of an allowance is its absence, so the
	// entry still grants the tree query it writes and never the content
	// store. Until Am. 1 go refused the whole entry; P-11 moved it.
	t.Run("allowances that are not a map are absent", func(t *testing.T) {
		env := newTestEnv(t)
		env.put(t, "app/users/alice", makeEntity(t, "app/user", userData{Name: "Alice"}))

		badAllow, _ := cbor.Marshal("not-a-map")
		grant := &types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"system/query"}},
			Resources:  types.CapabilityScope{Include: []string{"*"}},
			Operations: types.CapabilityScope{Include: []string{"find"}},
			Allowances: cbor.RawMessage(badAllow),
		}
		if result, status := env.findWithGrant(t, types.QueryExpressionData{TypeFilter: "app/user"}, grant); status != 200 || result.Total != 1 {
			t.Fatalf("a tree find under unreadable allowances answered %d with %d results, want 200 with 1", status, result.Total)
		}
		if _, status := env.findWithGrant(t, types.QueryExpressionData{TypeFilter: "app/user", Scope: "content_store"}, grant); status != 403 {
			t.Fatalf("a content-store find under unreadable allowances answered %d, want 403", status)
		}
	})
}
