package compute

import (
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// The positive halves of TestHoleA67_ComputeClosureScopeReadsAnyHeldEntity
// (A-67 DRAFT 3 §12.3, COMPUTE §2.3 N4): a closure's entity binding still
// resolves when the binding was SUPPLIED, and when the closure is one THIS
// evaluation created (N4 holds for it).

func scopeDoc(t *testing.T) entity.Entity {
	t.Helper()
	raw, _ := ecf.Encode(map[string]string{"c": "the caller's own"})
	x, err := entity.NewEntity("test/doc", cbor.RawMessage(raw))
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func TestLoadScope_ASuppliedBindingResolves(t *testing.T) {
	ctx, cs := testCtx()
	x := scopeDoc(t)
	supply := func(e entity.Entity) hash.Hash { ctx.Included[e.ContentHash] = e; cs.Put(e); return e.ContentHash }
	xh := supply(x)
	sH := supply(mustE(types.ComputeScopeData{Bindings: map[string]types.ComputeScopeBinding{
		"s": {Kind: types.ScopeBindingKindEntity, EntityHash: &xh},
	}}.ToEntity()))
	body := supply(mustE(types.ComputeLookupScopeData{Name: "s"}.ToEntity()))
	closure := supply(mustE(types.ComputeClosureData{Params: []string{}, Body: body, Env: &sH}.ToEntity()))
	apply := mustE(types.ComputeApplyData{Fn: closure, Args: map[string]hash.Hash{}}.ToEntity())
	res, err := Evaluate(apply, NewScope(), DefaultBudget(), ctx)
	if err != nil {
		t.Fatalf("a supplied binding must resolve: %v", err)
	}
	if got, ok := res.(entity.Entity); !ok || got.ContentHash != x.ContentHash {
		t.Fatalf("got %v, want the supplied entity", res)
	}
}

func TestLoadScope_AClosureThisEvaluationCreatedKeepsN4(t *testing.T) {
	ctx, cs := testCtx()
	x := scopeDoc(t)
	mustPut(t, cs, x) // held, NOT supplied: only N4 can resolve it
	body := mustPut(t, cs, mustE(types.ComputeLookupScopeData{Name: "s"}.ToEntity()))
	lambda := mustE(types.ComputeLambdaData{Params: []string{}, Body: body}.ToEntity())
	scope := NewScope()
	scope.Set("s", x)
	v, err := Evaluate(lambda, scope, DefaultBudget(), ctx)
	if err != nil {
		t.Fatal(err)
	}
	closure, ok := v.(entity.Entity)
	if !ok || closure.Type != types.TypeComputeClosure {
		t.Fatalf("lambda did not produce a closure: %v", v)
	}
	cH := mustPut(t, cs, closure)
	apply := mustE(types.ComputeApplyData{Fn: cH, Args: map[string]hash.Hash{}}.ToEntity())
	res, err := Evaluate(apply, NewScope(), DefaultBudget(), ctx)
	if err != nil {
		t.Fatalf("a closure this evaluation created must resolve its bindings (N4): %v", err)
	}
	if got, ok := res.(entity.Entity); !ok || got.ContentHash != x.ContentHash {
		t.Fatalf("got %v, want the captured entity", res)
	}

	// The same closure reached in a FRESH evaluation is request-named: the
	// held-only binding is scope_unreachable, as an unheld one.
	// The closure, its body and its scope are supplied (A-67 Am. 3 §15.4:
	// a held compute-typed entity is not resolvable by hash alone), so the
	// binding is the only thing in question.
	fresh := &EvalContext{ContentStore: cs, Included: map[hash.Hash]entity.Entity{}}
	var cd types.ComputeClosureData
	derr := ecf.Decode(closure.Data, &cd)
	if derr != nil || cd.Env == nil {
		t.Fatalf("closure has no env: %v", derr)
	}
	for _, h := range []hash.Hash{cH, body, *cd.Env} {
		e, ok := cs.Get(h)
		if !ok {
			t.Fatalf("%s not held", h)
		}
		fresh.Included[h] = e
	}
	if _, err := Evaluate(apply, NewScope(), DefaultBudget(), fresh); err == nil {
		t.Fatal("a request-named closure resolved a binding that was neither supplied nor readable")
	} else if ce, ok := err.(*ComputeError); !ok || ce.Code != ErrScopeUnreachable {
		t.Fatalf("got %v, want %s", err, ErrScopeUnreachable)
	}
}
