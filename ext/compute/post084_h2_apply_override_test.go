package compute

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestPost084H2_ApplyRefusesAnOverrideOfAnotherType is core -H DRAFT 1 H2 at
// compute/apply's dual check (check_grant_covers, EXTENSION-COMPUTE §3.3): a
// provided capability is "decodable as a capability" only if it is a
// system/capability/token. The override reaches this check without
// verify_capability_chain, so H1 never reads its type. An entity of type
// primitive/any carrying a covering token's fields is permission_denied and
// nothing is dispatched. Control: the same fields as a token dispatch with the
// override.
//
// Red before H2 at go: the check decoded the fields and dispatched.
func TestPost084H2_ApplyRefusesAnOverrideOfAnotherType(t *testing.T) {
	peer := mustPeerID(t)
	token := makeCapEntity(t, []string{"*"}, []string{"system/tree"}, []string{"/" + peer + "/app/public/*"})
	for _, typ := range []string{types.TypeCapToken, "primitive/any"} {
		t.Run(typ, func(t *testing.T) {
			cs := store.NewMemoryContentStore()
			handlerGrant := makeCapEntity(t, []string{"*"}, []string{"system/tree"}, []string{"*"})
			provided, err := entity.NewEntity(typ, token.Data)
			if err != nil {
				t.Fatal(err)
			}
			providedHash := mustPut(t, cs, provided)
			lookupCapEnt := mustE(types.ComputeLookupScopeData{Name: "caller_cap"}.ToEntity())
			lookupCapHash := mustPut(t, cs, lookupCapEnt)
			resourceLit := mustE(types.ComputeLiteralData{
				Value: types.ResourceTarget{Targets: []string{"/" + peer + "/app/public/y"}},
			}.ToEntity())
			resourceLitHash := mustPut(t, cs, resourceLit)
			applyEnt := mustE(types.ComputeApplyData{
				Path:       "system/tree",
				Operation:  "get",
				Resource:   resourceLitHash,
				Capability: lookupCapHash,
			}.ToEntity())
			dispatched := false
			ctx := &EvalContext{
				ContentStore: cs,
				LocalPeerID:  peer,
				Capability:   handlerGrant,
				Included:     map[hash.Hash]entity.Entity{providedHash: provided},
				DispatchExecute: func(path, op string, resource *types.ResourceTarget, p entity.Entity, override *entity.Entity) (*handler.Response, error) {
					dispatched = true
					return &handler.Response{Status: 200}, nil
				},
			}
			supplyTo(ctx, lookupCapEnt, resourceLit)
			scope := NewScope()
			scope.Set("caller_cap", provided)

			_, err = Evaluate(applyEnt, scope, DefaultBudget(), ctx)
			if typ == types.TypeCapToken {
				if err != nil || !dispatched {
					t.Fatalf("control: a token override covering the target: err=%v dispatched=%v, want dispatched", err, dispatched)
				}
				return
			}
			if dispatched {
				t.Fatal("compute/apply dispatched under an override that is not a system/capability/token (-H H2)")
			}
			if ce, ok := err.(*ComputeError); !ok || ce.Code != ErrPermissionDenied {
				t.Fatalf("a %s override: %v, want permission_denied", typ, err)
			}
		})
	}
}
