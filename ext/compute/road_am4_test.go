package compute

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestRoadAm4_E1BindsParamsAsTheRequestsEntityAndAnAbsentResourceAsNull is
// COMPUTE road Am. 4 (§12) at E1: lookup/scope("resource") on a request with
// no resource answers null, never scope_unreachable; lookup/scope("params")
// answers the request's params entity; and a request that reaches E1 with no
// params binds no zero-hash reference: the name is unbound, and lookup/scope
// answers it as any unbound name (not_found).
// Mutation: bind req.Params unconditionally → the third arm answers a
// zero-hash entity, not an unbound name.
func TestRoadAm4_E1BindsParamsAsTheRequestsEntityAndAnAbsentResourceAsNull(t *testing.T) {
	run := func(t *testing.T, name string, params entity.Entity) *handler.Response {
		t.Helper()
		cs := store.NewMemoryContentStore()
		li := store.NewMemoryLocationIndex()
		exprPath := "/peer1/app/handler/expr"
		exprHash := mustPut(t, cs, mustE(types.ComputeLookupScopeData{Name: name}.ToEntity()))
		li.Set(exprPath, exprHash)
		hd := mustE(types.HandlerData{Interface: "system/handler/app/handler", ExpressionPath: exprPath, Expression: &exprHash}.ToEntity())
		li.Set("/peer1/app/handler", mustPut(t, cs, hd))
		hctx := &handler.HandlerContext{
			LocalPeerID: "peer1", Store: cs, LocationIndex: li, HandlerPattern: "app/handler",
			HandlerGrant:     makeCapEntity(t, []string{"get"}, []string{"system/tree"}, []string{"/peer1/app/handler/*"}),
			CallerCapability: makeCapEntity(t, []string{"*"}, []string{"*"}, []string{"*"}),
		}
		resp, err := NewHandler(nil).EvaluateAtPath(context.Background(), exprPath,
			&handler.Request{Path: "app/handler", Operation: "process", Params: params, Context: hctx})
		if err != nil {
			t.Fatalf("EvaluateAtPath: %v", err)
		}
		if resp.Status != 200 {
			t.Fatalf("lookup/scope(%q) answered %d", name, resp.Status)
		}
		return resp
	}
	errCode := func(resp *handler.Response) string {
		if resp.Result.Type != types.TypeComputeError {
			return ""
		}
		var e map[string]any
		_ = ecf.Decode(resp.Result.Data, &e)
		c, _ := e["code"].(string)
		return c
	}

	p := mustE(types.ComputeLiteralData{Value: uint64(5)}.ToEntity())
	if resp := run(t, "resource", p); errCode(resp) != "" {
		t.Errorf("lookup/scope(resource) with no resource answered compute/error %q, want null", errCode(resp))
	}
	if resp := run(t, "params", p); errCode(resp) != "" || resp.Result.ContentHash != p.ContentHash {
		t.Errorf("lookup/scope(params) answered %s (%q), want the request's params entity %s", resp.Result.ContentHash, errCode(resp), p.ContentHash)
	}
	if resp := run(t, "params", entity.Entity{}); errCode(resp) != "not_found" {
		t.Errorf("lookup/scope(params) with no params answered type %s code %q, want an unbound name's not_found (no zero-hash reference is bound)", resp.Result.Type, errCode(resp))
	}
}
