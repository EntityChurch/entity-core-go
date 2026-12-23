package compute

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestRow70_ACallerBehalfActIsBoundedByTheServeBound is -C Am. 10 row 70,
// with row 65's refused half at an entity-native handler, in process on the
// dispatch road (EvaluateAtPath, ServeBound as dispatch derives it from the
// handler's max_scope). The handler's grant G is tree put on app/own/*; its
// max_scope M is tree put on app/shared/*; the caller's capability covers
// both. The expression puts on the caller's behalf (compute/apply under
// lookup/scope("caller_capability")):
//
//   - M declared, target in M and outside G → admitted (row 70);
//   - M declared, target in G and outside M → refused (row 65's refused
//     half: the caller covers it, the serve bound does not);
//   - no max_scope (the serve bound is G), target in M and outside G →
//     refused, and target in G → admitted: no answer moves.
//
// Red before row 70: the ceiling was G whatever M said, so the first case
// was refused and the second admitted. Mutation: drop CallerBehalfCeiling
// from EvaluateAtPath → the same two answers.
func TestRow70_ACallerBehalfActIsBoundedByTheServeBound(t *testing.T) {
	local := mustPeerID(t) // a decodable peer id: paths canonicalize in its frame
	grant := func(res string) []types.GrantEntry {
		return []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Operations: types.CapabilityScope{Include: []string{"put"}},
			Resources:  types.CapabilityScope{Include: []string{res}},
		}}
	}
	run := func(t *testing.T, maxScope []types.GrantEntry, target string) bool {
		t.Helper()
		cs := store.NewMemoryContentStore()
		li := store.NewMemoryLocationIndex()
		// G: put on app/own/*, and get where its expression's nodes are bound.
		g := types.CapabilityTokenData{Grants: append(grant("app/own/*"), types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
			Resources:  types.CapabilityScope{Include: []string{"app/handler/*"}},
		}), CreatedAt: 1000}
		gEnt := mustE(g.ToEntity())
		resource := mustPut(t, cs, mustE(types.ComputeLiteralData{Value: types.ResourceTarget{Targets: []string{target}}}.ToEntity()))
		callerCap := mustPut(t, cs, mustE(types.ComputeLookupScopeData{Name: "caller_capability"}.ToEntity()))
		li.Set("/"+local+"/app/handler/sub-0", resource)
		li.Set("/"+local+"/app/handler/sub-1", callerCap)
		exprHash := mustPut(t, cs, mustE(types.ComputeApplyData{
			Path: "system/tree", Operation: "put", Resource: resource, Capability: callerCap,
		}.ToEntity()))
		exprPath := "/" + local + "/app/handler/expr"
		li.Set(exprPath, exprHash)
		hd := mustE(types.HandlerData{Interface: "system/handler/app/handler", ExpressionPath: exprPath, Expression: &exprHash, MaxScope: maxScope}.ToEntity())
		li.Set("/"+local+"/app/handler", mustPut(t, cs, hd))
		dispatched := false
		hctx := &handler.HandlerContext{
			LocalPeerID: crypto.PeerID(local), Store: cs, LocationIndex: li, HandlerPattern: "app/handler",
			HandlerGrant:     gEnt,
			ServeBound:       capability.ServeBound(maxScope, g).Grants,
			CallerCapability: makeCapEntity(t, []string{"put"}, []string{"system/tree"}, []string{"*"}),
			Execute: func(context.Context, string, string, entity.Entity, ...handler.ExecuteOption) (*handler.Response, error) {
				dispatched = true
				return handler.NewResponse(200, types.TypeComputeLiteral, types.ComputeLiteralData{Value: int64(1)})
			},
		}
		_, err := NewHandler(nil).EvaluateAtPath(context.Background(), exprPath,
			&handler.Request{Path: "app/handler", Operation: "process", Context: hctx})
		if err != nil {
			t.Fatalf("EvaluateAtPath: %v", err)
		}
		return dispatched
	}
	shared, own := "/"+local+"/app/shared/x", "/"+local+"/app/own/x"
	m := grant("app/shared/*")
	if !run(t, m, shared) {
		t.Error("max_scope declared: a caller-behalf put inside max_scope and outside the grant was refused (row 70: the serve bound is the ceiling)")
	}
	if run(t, m, own) {
		t.Error("max_scope declared: a caller-behalf put inside the grant and outside max_scope was admitted (row 65's refused half)")
	}
	if run(t, nil, shared) {
		t.Error("no max_scope: a caller-behalf put outside the grant was admitted (the serve bound is the grant)")
	}
	if !run(t, nil, own) {
		t.Error("control: no max_scope, a caller-behalf put inside the grant was refused")
	}
}
