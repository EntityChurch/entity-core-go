package validate

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

const (
	rowCX19 = "cx19_a_closure_an_array_binding_holds_is_referenced_by_hash_in_the_stored_scope"
	cx19Ref = "EXTENSION-COMPUTE §2.3 N1 (\"referenced by content hash into the content store and tagged with its kind, never inlined\") as " + cxRoadAm1 + " Am. 2 section 10.2 rules it, row CX-19 — an entity-native handler whose recorded expression is let k = lambda() literal(1) in let x = map(range(1), lambda(i) lookup/scope(k)) in lambda() lookup/scope(x) answers 200 with a compute/closure whose env is the hash, computed by the check, of the compute/scope {k: {kind: entity, entity_hash: K}, x: {kind: value, value: [K]}} (with the four §3.2 E1 names operation, params, resource and caller_capability shadowed by let to literal(0), so the scope is known whatever a peer binds an absent params or resource to), K the closure the same peer returns for lambda() literal(1) made under the same shadowing: the closure the array holds is its bare hash, not the closure inlined. Control: map's fn returns literal(1), so x is [1] and the scope holds no closure in it"
)

// computeCX19Row is CX-19. It registers entity-native handlers as CX-18
// does, under app/validate/compute-cx19/.
func computeCX19Row(ctx context.Context, r *CheckRunner, client *PeerClient, peerID, tp string) {
	r.Declare(rowCX19, cx19Ref)
	r.Run(rowCX19, func() CheckOutcome {
		if out, ok := r.Require("handler_present"); !ok {
			return out
		}
		// dispatch registers an entity-native handler whose
		// expression path holds expr, binds subs beneath it where its grant
		// reads them (as CX-18 does), and dispatches to it.
		// Per run: a handler registered by an earlier run at the same pattern
		// pins its own expression.
		nb := make([]byte, 4)
		if _, err := rand.Read(nb); err != nil {
			return FailCheck("nonce: " + err.Error())
		}
		run := hex.EncodeToString(nb)
		dispatch := func(name string, expr entity.Entity, subs ...entity.Entity) (types.ExecuteResponseData, error) {
			pattern := "app/validate/compute-cx19/" + run + "/" + name
			exprPath := pattern + "/expr"
			for i, e := range subs {
				putCE(ctx, client, fmt.Sprintf("%s/sub-%d", pattern, i), e)
			}
			if _, err := client.TreePut(ctx, exprPath, expr); err != nil {
				return types.ExecuteResponseData{}, fmt.Errorf("put expression: %w", err)
			}
			// Its grant reads its own subtree, where its sub-expressions are
			// bound: the let bindings resolve there (a closure CX-18 returns
			// unapplied never reads its body).
			if err := registerHandler(ctx, client, peerID, pattern, exprPath, []types.GrantEntry{treeGetGrant("/" + peerID + "/" + pattern + "/*")}); err != nil {
				return types.ExecuteResponseData{}, fmt.Errorf("register an entity-native handler: %w", err)
			}
			return executeRaw(ctx, client, peerID, pattern, "compute", nil)
		}
		closureOf := func(resp types.ExecuteResponseData, what string) (entity.Entity, types.ComputeClosureData, string) {
			if resp.Status != 200 {
				return entity.Entity{}, types.ComputeClosureData{}, fmt.Sprintf("%s answered %d %s; want 200 with a compute/closure (%s)", what, resp.Status, errorCodeOf(resp), cx19Ref)
			}
			ent, err := decodeComputeEntity(resp)
			if err != nil || ent.Type != types.TypeComputeClosure {
				code, _ := decodeComputeErrorCodeAnyStatus(resp)
				return entity.Entity{}, types.ComputeClosureData{}, fmt.Sprintf("%s answered 200 %s %q (%v); want a compute/closure (%s)", what, ent.Type, code, err, cx19Ref)
			}
			var cd types.ComputeClosureData
			if err := ecf.Decode(ent.Data, &cd); err != nil {
				return entity.Entity{}, types.ComputeClosureData{}, fmt.Sprintf("%s: the closure does not decode: %v (%s)", what, err, cx19Ref)
			}
			return ent, cd, ""
		}

		one, _ := types.ComputeLiteralData{Value: uint64(1)}.ToEntity()
		oneH := one.ContentHash
		lamK, _ := types.ComputeLambdaData{Params: []string{}, Body: oneH}.ToEntity()
		lamKH := lamK.ContentHash

		// The four E1 names are shadowed with literal(0): section 3.2 binds
		// them from the request, and how an absent params or resource is
		// bound is not pinned, so the env would otherwise not be known.
		zero, _ := types.ComputeLiteralData{Value: uint64(0)}.ToEntity()
		ambient := []string{"operation", "params", "resource", "caller_capability"}
		shadow := func(body entity.Entity) entity.Entity {
			var b []types.ComputeLetBinding
			for _, n := range ambient {
				b = append(b, types.ComputeLetBinding{Name: n, Value: zero.ContentHash})
			}
			e, _ := types.ComputeLetData{Bindings: b, Body: body.ContentHash}.ToEntity()
			return e
		}

		// K, as this peer returns it (CX-18's shape) under the same
		// shadowing: the check does not assume a closure's encoding, only
		// N1's rule for the scope.
		resp, err := dispatch("k", shadow(lamK), zero, one, lamK)
		if err != nil {
			return FailCheck("K: " + err.Error())
		}
		kEnt, _, msg := closureOf(resp, "lambda() literal(1)")
		if msg != "" {
			return FailCheck(msg)
		}
		K := kEnt.ContentHash

		lookK, _ := types.ComputeLookupScopeData{Name: "k"}.ToEntity()
		lookX, _ := types.ComputeLookupScopeData{Name: "x"}.ToEntity()
		rangeOne, _ := types.ComputeApplyData{Path: "system/compute/builtins/range", Operation: "eval", Args: map[string]hash.Hash{"n": oneH}}.ToEntity()
		result, _ := types.ComputeLambdaData{Params: []string{}, Body: lookX.ContentHash}.ToEntity()

		// arm builds let k = lambda() literal(1) in let x = map(range(1),
		// lambda(i) <fnBody>) in lambda() lookup/scope(x), dispatches it, and
		// returns the closure's env and the env the check expects.
		arm := func(name string, fnBody entity.Entity, xValue []interface{}) (hash.Hash, hash.Hash, string) {
			fn, _ := types.ComputeLambdaData{Params: []string{"i"}, Body: fnBody.ContentHash}.ToEntity()
			mapX, _ := types.ComputeApplyData{Path: "system/compute/builtins/map", Operation: "eval", Args: map[string]hash.Hash{"collection": rangeOne.ContentHash, "fn": fn.ContentHash}}.ToEntity()
			letX, _ := types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "x", Value: mapX.ContentHash}}, Body: result.ContentHash}.ToEntity()
			letK, _ := types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "k", Value: lamKH}}, Body: letX.ContentHash}.ToEntity()
			resp, err := dispatch(name, shadow(letK), zero, one, lamK, lookK, lookX, rangeOne, result, fn, mapX, letX, letK, fnBody)
			if err != nil {
				return hash.Hash{}, hash.Hash{}, name + ": " + err.Error()
			}
			_, cd, msg := closureOf(resp, name)
			if msg != "" {
				return hash.Hash{}, hash.Hash{}, msg
			}
			if cd.Env == nil {
				return hash.Hash{}, hash.Hash{}, fmt.Sprintf("%s: the closure over x carries no env (%s)", name, cx19Ref)
			}
			k := K
			bindings := map[string]types.ComputeScopeBinding{
				"k": {Kind: types.ScopeBindingKindEntity, EntityHash: &k},
				"x": {Kind: types.ScopeBindingKindValue, Value: xValue},
			}
			for _, n := range ambient {
				bindings[n] = types.ComputeScopeBinding{Kind: types.ScopeBindingKindValue, Value: uint64(0)}
			}
			scope, err := types.ComputeScopeData{Bindings: bindings}.ToEntity()
			if err != nil {
				return hash.Hash{}, hash.Hash{}, "fixture: the expected scope: " + err.Error()
			}
			return *cd.Env, scope.ContentHash, ""
		}

		got, want, msg := arm("ctl", one, []interface{}{uint64(1)})
		if msg != "" {
			return FailCheck("control: " + msg)
		}
		if got != want {
			return FailCheck(fmt.Sprintf("control: x = [1], the closure's env is %s; want %s, the scope {k: K by hash, x: [1]} — the row cannot attribute a difference to the closure in x (%s)", got, want, cx19Ref))
		}
		got, want, msg = arm("main", lookK, []interface{}{K})
		if msg != "" {
			return FailCheck(msg)
		}
		if got != want {
			return FailCheck(fmt.Sprintf("x = [k]: the closure's env is %s; want %s, the scope with x's array holding K by its bare hash — a closure an array binding holds is referenced by hash, never inlined (%s)", got, want, cx19Ref))
		}
		return PassCheck("x = [k]: env is the scope with K by hash in x's array; control x = [1]: env is the scope with no closure in it")
	})
}
