package compute

import (
	"context"
	"fmt"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// CX-19 (road-and-memo draft Am. 2 §10.2; N1): an entity-native handler over
// let k = lambda() literal(1) in let x = map(range(1), lambda(i) k) in
// lambda() x answers a closure whose env is the scope {k: K by entity hash,
// x: [K]}, K referenced by its bare hash in x's array, never inlined.
// Control: map's fn returns literal(1), so x is [1].
//
// The entity-native scope's four ambient names (§3.2 E1) are shadowed with
// literal(0), so the env is known whatever a peer binds an absent params or
// resource to.
//
// Mutation: store an array-valued binding with unroadDeep (go until
// 2026-12-10) → the closure is inlined in x and env is another hash.
func TestCX19_AClosureAnArrayBindingHoldsIsReferencedByHash(t *testing.T) {
	run := func(t *testing.T, all []entity.Entity, root entity.Entity) *handler.Response {
		t.Helper()
		cs := store.NewMemoryContentStore()
		li := store.NewMemoryLocationIndex()
		for i, e := range all {
			// Bound where the handler's grant reads them, as CX-18 binds
			// its sub-expressions.
			li.Set(fmt.Sprintf("/peer1/app/handler/sub-%d", i), mustPut(t, cs, e))
		}
		exprPath := "/peer1/app/handler/expr"
		exprHash := mustPut(t, cs, root)
		li.Set(exprPath, exprHash)
		hd := mustE(types.HandlerData{Interface: "system/handler/app/handler", ExpressionPath: exprPath, Expression: &exprHash}.ToEntity())
		li.Set("/peer1/app/handler", mustPut(t, cs, hd))
		hctx := &handler.HandlerContext{
			LocalPeerID:      "peer1",
			Store:            cs,
			LocationIndex:    li,
			HandlerPattern:   "app/handler",
			HandlerGrant:     makeCapEntity(t, []string{"get"}, []string{"system/tree"}, []string{"/peer1/app/handler/*"}),
			CallerCapability: makeCapEntity(t, []string{"*"}, []string{"*"}, []string{"*"}),
		}
		resp, err := NewHandler(nil).EvaluateAtPath(context.Background(), exprPath, &handler.Request{Path: "app/handler", Operation: "process", Context: hctx})
		if err != nil {
			t.Fatalf("EvaluateAtPath: %v", err)
		}
		return resp
	}
	closure := func(t *testing.T, resp *handler.Response, what string) (entity.Entity, types.ComputeClosureData) {
		t.Helper()
		if resp.Status != 200 || resp.Result.Type != types.TypeComputeClosure {
			t.Fatalf("%s answered %d %s %s; want 200 with a compute/closure", what, resp.Status, resp.Result.Type, resp.Result.Data)
		}
		var cd types.ComputeClosureData
		if err := ecf.Decode(resp.Result.Data, &cd); err != nil {
			t.Fatal(err)
		}
		return resp.Result, cd
	}

	one := mustE(types.ComputeLiteralData{Value: uint64(1)}.ToEntity())
	lamK := mustE(types.ComputeLambdaData{Params: []string{}, Body: one.ContentHash}.ToEntity())
	// K as the expression makes it: under the same shadowed names, so its
	// own env is the one k gets inside the arms.
	kRoot, kSubs := shadowAmbient(lamK)
	kEnt, _ := closure(t, run(t, append(kSubs, one, lamK), kRoot), "lambda() literal(1)")
	K := kEnt.ContentHash

	lookK := mustE(types.ComputeLookupScopeData{Name: "k"}.ToEntity())
	lookX := mustE(types.ComputeLookupScopeData{Name: "x"}.ToEntity())
	rng := mustE(types.ComputeApplyData{Path: "system/compute/builtins/range", Operation: "eval", Args: map[string]hash.Hash{"n": one.ContentHash}}.ToEntity())
	result := mustE(types.ComputeLambdaData{Params: []string{}, Body: lookX.ContentHash}.ToEntity())
	arm := func(t *testing.T, fnBody entity.Entity, xValue []interface{}) {
		t.Helper()
		fn := mustE(types.ComputeLambdaData{Params: []string{"i"}, Body: fnBody.ContentHash}.ToEntity())
		mapX := mustE(types.ComputeApplyData{Path: "system/compute/builtins/map", Operation: "eval", Args: map[string]hash.Hash{"collection": rng.ContentHash, "fn": fn.ContentHash}}.ToEntity())
		letX := mustE(types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "x", Value: mapX.ContentHash}}, Body: result.ContentHash}.ToEntity())
		letK := mustE(types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "k", Value: lamK.ContentHash}}, Body: letX.ContentHash}.ToEntity())
		root, subs := shadowAmbient(letK)
		_, cd := closure(t, run(t, append(subs, one, lamK, lookK, lookX, rng, result, fn, mapX, letX, fnBody, letK), root), "the handler")
		want := mustE(cx19Scope(K, xValue).ToEntity())
		if cd.Env == nil || *cd.Env != want.ContentHash {
			t.Fatalf("env is %v; want %s, the scope with x = %v", cd.Env, want.ContentHash, xValue)
		}
	}
	t.Run("control", func(t *testing.T) { arm(t, one, []interface{}{uint64(1)}) })
	t.Run("x holds k", func(t *testing.T) { arm(t, lookK, []interface{}{K}) })
}

// shadowAmbient wraps body in let operation = params = resource =
// caller_capability = literal(0), and returns the root and its parts.
func shadowAmbient(body entity.Entity) (entity.Entity, []entity.Entity) {
	zero := mustE(types.ComputeLiteralData{Value: uint64(0)}.ToEntity())
	var b []types.ComputeLetBinding
	for _, n := range []string{"operation", "params", "resource", "caller_capability"} {
		b = append(b, types.ComputeLetBinding{Name: n, Value: zero.ContentHash})
	}
	root := mustE(types.ComputeLetData{Bindings: b, Body: body.ContentHash}.ToEntity())
	return root, []entity.Entity{zero}
}

// cx19Scope is the scope CX-19's closure closes over: the four shadowed
// ambient names at 0, k by entity hash, x as given.
func cx19Scope(k hash.Hash, x []interface{}) types.ComputeScopeData {
	b := map[string]types.ComputeScopeBinding{
		"k": {Kind: types.ScopeBindingKindEntity, EntityHash: &k},
		"x": {Kind: types.ScopeBindingKindValue, Value: x},
	}
	for _, n := range []string{"operation", "params", "resource", "caller_capability"} {
		b[n] = types.ComputeScopeBinding{Kind: types.ScopeBindingKindValue, Value: uint64(0)}
	}
	return types.ComputeScopeData{Bindings: b}
}
