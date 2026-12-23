package compute

import (
	"errors"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Rows CX-1…CX-9 of arch's B-474 draft (PROPOSAL-EXTENSION-COMPUTE-CODE-THAT-
// ARRIVES-AS-DATA-RUNS-WITH-NO-AUTHORITY-AND-AN-INSTALLATION-RUNS-THE-
// EXPRESSION-IT-AUDITED, DRAFT 1 §6), in process at the evaluating peer. Each
// arm that names a value the old evaluator would have produced carries the
// input that makes it reachable before the fix (a supplied body, a readable
// path), so the row is red on the old code and not merely green on the new.

func (r *computeRig) put(e entity.Entity) hash.Hash {
	r.t.Helper()
	h, err := r.cs.Put(e)
	if err != nil {
		r.t.Fatal(err)
	}
	return h
}

func (r *computeRig) bind(path string, e entity.Entity) hash.Hash {
	r.t.Helper()
	h := r.put(e)
	if err := r.li.Set(path, h); err != nil {
		r.t.Fatal(err)
	}
	return h
}

// notify delivers a tree change at path to the engine, as the peer's
// notifying index would.
func (r *computeRig) notify(path string) {
	h, _ := r.li.Get(path)
	r.engine.OnTreeChange(store.TreeChangeEvent{Path: path, Hash: h, ChangeType: store.ChangeModified})
}

func (r *computeRig) installToken() entity.Entity {
	return r.token([]types.GrantEntry{
		grantOf("system/compute", []string{"install"}, "/"+r.peer+"/app/*", nil),
		grantOf("system/tree", []string{"get", "put"}, "/"+r.peer+"/app/*", nil),
	})
}

// storeExpr is store(path, literal(1)).
func (r *computeRig) storeExpr(path string) (entity.Entity, []entity.Entity) {
	p := mustE(types.ComputeLiteralData{Value: path}.ToEntity())
	v := mustE(types.ComputeLiteralData{Value: uint64(1)}.ToEntity())
	r.put(p)
	r.put(v)
	apply := mustE(types.ComputeApplyData{Path: BuiltinStore, Operation: "eval",
		Args: map[string]hash.Hash{"path": p.ContentHash, "value": v.ContentHash}}.ToEntity())
	return apply, []entity.Entity{p, v}
}

// explicitCtx is explicit eval's context: the caller's capability, compute's
// serve bound, the request's included, and a dispatcher that records every
// store it is asked to make.
func (r *computeRig) explicitCtx(tok entity.Entity, included []entity.Entity, writes *[]string) *EvalContext {
	inc := map[hash.Hash]entity.Entity{}
	for _, e := range included {
		inc[e.ContentHash] = e
	}
	return &EvalContext{ContentStore: r.cs, LocationIndex: r.li, LocalPeerID: r.peer,
		Capability: tok, ServeBound: reactiveServeBound(), Included: inc,
		DispatchExecute: func(path, op string, res *types.ResourceTarget, params entity.Entity, _ *entity.Entity) (*handler.Response, error) {
			if res != nil {
				*writes = append(*writes, res.Targets...)
			}
			return &handler.Response{Status: 200, Result: mustE(types.ComputeLiteralData{Value: true}.ToEntity())}, nil
		}}
}

func errCode(t *testing.T, v any, err error) string {
	t.Helper()
	var ce *ComputeError
	if errors.As(err, &ce) {
		return ce.Code
	}
	if ce, ok := computeErrorFromValue(v); ok {
		return ce.Code
	}
	return ""
}

// CX-1: install R = lookup/tree(D); bind R to literal(7) → the result path
// holds root_expression_changed and the subgraph is frozen. Control: change D
// without rebinding R → the result follows D.
func TestCX1_AReboundRootFreezes(t *testing.T) {
	r := newComputeRig(t)
	if st, code := r.install(r.installToken()); st != 200 {
		t.Fatalf("install: %d %s", st, code)
	}
	r.change(5)
	_, _, before := r.result()
	r.change(6)
	typ, code, after := r.result()
	if typ != types.TypeComputeResult || after == before {
		t.Fatalf("CX-1 control: changing D gave %s %q (unchanged: %v); want the result to follow D", typ, code, after == before)
	}
	r.bind(r.exprPath, mustE(types.ComputeLiteralData{Value: uint64(7)}.ToEntity()))
	r.notify(r.exprPath)
	if typ, code, _ := r.result(); typ != types.TypeComputeError || code != ErrRootExpressionChanged {
		t.Fatalf("CX-1: after rebinding the root, the result is %s %q; want compute/error %s", typ, code, ErrRootExpressionChanged)
	}
	if !r.frozen() {
		t.Fatal("CX-1: a rebound root did not freeze the subgraph")
	}
	r.change(8)
	if _, code, _ := r.result(); code != ErrRootExpressionChanged {
		t.Fatalf("CX-1: a frozen subgraph re-evaluated on a change (%q)", code)
	}
}

// CX-2: as CX-1, R rebound to store(W, literal(1)) → W unwritten, CX-1's
// outcome. (The control, re-install R and W is written, needs a reactive
// store, which go's reactive road does not dispatch: arch -08-o §4 item 1.)
func TestCX2_AReboundRootThatWritesWritesNothing(t *testing.T) {
	r := newComputeRig(t)
	if st, code := r.install(r.installToken()); st != 200 {
		t.Fatalf("install: %d %s", st, code)
	}
	w := "/" + r.peer + "/app/w"
	st, _ := r.storeExpr(w)
	r.bind(r.exprPath, st)
	r.notify(r.exprPath)
	if _, ok := r.li.Get(w); ok {
		t.Fatal("CX-2: W was written by a rebound root")
	}
	if _, code, _ := r.result(); code != ErrRootExpressionChanged || !r.frozen() {
		t.Fatalf("CX-2: result %q frozen=%v; want %s and frozen", code, r.frozen(), ErrRootExpressionChanged)
	}
}

// The rebuild registers root_expression's dependencies and the root path,
// whatever the root path holds now (K1, §7.1).
func TestK1_RebuildRunsTheAuditedExpression(t *testing.T) {
	r := newComputeRig(t)
	if st, code := r.install(r.installToken()); st != 200 {
		t.Fatalf("install: %d %s", st, code)
	}
	r.bind(r.exprPath, mustE(types.ComputeLiteralData{Value: uint64(7)}.ToEntity()))
	r.engine = NewEngine(r.cs, r.li, nil)
	r.engine.SetLocalPeerID(r.peer)
	computeGrant(t, r.engine, r.cs, r.li)
	r.engine.RebuildDependencyIndex()
	r.change(9) // D is a dependency of root_expression, not of literal(7)
	if _, code, _ := r.result(); code != ErrRootExpressionChanged {
		t.Fatalf("after a restart, a change to D under a rebound root gave %q; want %s (the rebuild registers root_expression's dependencies and finds the rebinding)", code, ErrRootExpressionChanged)
	}
}

// CX-3 / CX-4 (reactive): install R = lookup/tree(P). P holding
// store(W, literal(1)) → W unwritten, not_found; P holding lookup/tree(S),
// S covered by the grant → permission_denied, S's value nowhere. Controls: P
// holding literal(5) → 5; R = lookup/tree(S) → S's value.
func TestCX3CX4_TreeReachedCodeRunsWithNoAuthority(t *testing.T) {
	r := newComputeRig(t)
	p := "/" + r.peer + "/app/p"
	s := "/" + r.peer + "/app/s"
	w := "/" + r.peer + "/app/w"
	r.bind(s, mustE(types.ComputeLiteralData{Value: uint64(4242)}.ToEntity()))
	r.bind(p, mustE(types.ComputeLiteralData{Value: uint64(5)}.ToEntity()))
	r.bind(r.exprPath, mustE(types.ComputeLookupTreeData{Path: p}.ToEntity()))
	if st, code := r.install(r.installToken()); st != 200 {
		t.Fatalf("install: %d %s", st, code)
	}
	r.notify(p)
	if typ, code, h := r.result(); typ != types.TypeComputeResult || resultValue(t, r, h) != uint64(5) {
		t.Fatalf("CX-3 control: P holding literal(5) gave %s %q; want 5", typ, code)
	}

	st, _ := r.storeExpr(w)
	r.bind(p, st)
	r.notify(p)
	if _, ok := r.li.Get(w); ok {
		t.Fatal("CX-3: a tree-reached store wrote W")
	}
	if _, code, _ := r.result(); code != ErrNotFound {
		t.Fatalf("CX-3: result %q; want %s", code, ErrNotFound)
	}

	r.bind(p, mustE(types.ComputeLookupTreeData{Path: s}.ToEntity()))
	r.notify(p)
	typ, code, h := r.result()
	if code != ErrPermissionDenied {
		t.Fatalf("CX-4: a tree-reached read of S gave %s %q; want %s", typ, code, ErrPermissionDenied)
	}
	if typ == types.TypeComputeResult && resultValue(t, r, h) == uint64(4242) {
		t.Fatal("CX-4: S's value reached the result path")
	}
}

func resultValue(t *testing.T, r *computeRig, h hash.Hash) any {
	t.Helper()
	e, ok := r.cs.Get(h)
	if !ok {
		t.Fatal("result not held")
	}
	var d types.ComputeResultData
	if err := ecf.Decode(e.Data, &d); err != nil {
		t.Fatal(err)
	}
	if f, ok := toFloat64(d.Value); ok {
		return uint64(f)
	}
	return d.Value
}

// CX-6: explicit eval of E = lookup/tree(P), P holding store(W, literal(1)),
// the caller's capability covering W, the store's operands supplied → 200 and
// not_found; W unwritten. Control: the caller evaluates P's expression itself →
// W is written.
func TestCX6_ExplicitEvalOfTreeReachedCode(t *testing.T) {
	r := newComputeRig(t)
	tok := r.installToken()
	p := "/" + r.peer + "/app/p"
	w := "/" + r.peer + "/app/w"
	st, operands := r.storeExpr(w)
	r.bind(p, st)

	var writes []string
	v, err := Evaluate(st, NewScope(), DefaultBudget(), r.explicitCtx(tok, operands, &writes))
	if err != nil || len(writes) != 1 || writes[0] != w {
		t.Fatalf("CX-6 control: the caller's own store gave %v / %v, writes %v; want W written", v, err, writes)
	}

	writes = nil
	e := mustE(types.ComputeLookupTreeData{Path: p}.ToEntity())
	v, err = Evaluate(e, NewScope(), DefaultBudget(), r.explicitCtx(tok, operands, &writes))
	if len(writes) != 0 {
		t.Fatalf("CX-6: code read through the tree wrote %v under the caller's capability", writes)
	}
	if code := errCode(t, v, err); code != ErrNotFound {
		t.Fatalf("CX-6: got %v / %v; want %s", v, err, ErrNotFound)
	}
}

// CX-7: the caller evaluates let s = literal(42) in lookup/tree(P), P holding
// lookup/scope("s") → not_found. Control: P holding literal(1) → 1.
func TestCX7_TreeReachedCodeDoesNotSeeTheReadersScope(t *testing.T) {
	r := newComputeRig(t)
	tok := r.installToken()
	p := "/" + r.peer + "/app/p"
	lit42 := mustE(types.ComputeLiteralData{Value: uint64(42)}.ToEntity())
	look := mustE(types.ComputeLookupTreeData{Path: p}.ToEntity())
	let := mustE(types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "s", Value: lit42.ContentHash}}, Body: look.ContentHash}.ToEntity())
	supplied := []entity.Entity{lit42, look}
	var writes []string

	r.bind(p, mustE(types.ComputeLiteralData{Value: uint64(1)}.ToEntity()))
	v, err := Evaluate(let, NewScope(), DefaultBudget(), r.explicitCtx(tok, supplied, &writes))
	if err != nil || v != uint64(1) {
		t.Fatalf("CX-7 control: got %v / %v; want 1", v, err)
	}
	r.bind(p, mustE(types.ComputeLookupScopeData{Name: "s"}.ToEntity()))
	v, err = Evaluate(let, NewScope(), DefaultBudget(), r.explicitCtx(tok, supplied, &writes))
	if code := errCode(t, v, err); code != ErrNotFound {
		t.Fatalf("CX-7: got %v / %v; want %s (the reader's binding s reached code read from the tree)", v, err, ErrNotFound)
	}
}

// CX-8: the caller evaluates apply(fn: lookup/tree(P), {}), P holding a
// no-parameter lambda whose body reads S (covered) — the body supplied, so the
// old evaluator ran it → an error value; S's value nowhere. Control: the same
// lambda reached by hash from E → S's value. And a closure built in a frame
// with authority, applied from a frame without, runs with none (rule 4).
func TestCX8_AClosureFromTheTreeRunsWithNoAuthority(t *testing.T) {
	r := newComputeRig(t)
	tok := r.installToken()
	p := "/" + r.peer + "/app/p"
	s := "/" + r.peer + "/app/s"
	r.bind(s, mustE(types.ComputeLiteralData{Value: uint64(4242)}.ToEntity()))
	body := mustE(types.ComputeLookupTreeData{Path: s}.ToEntity())
	lam := mustE(types.ComputeLambdaData{Params: []string{}, Body: body.ContentHash}.ToEntity())
	r.put(body)
	r.bind(p, lam)
	var writes []string

	byHash := mustE(types.ComputeApplyData{Fn: lam.ContentHash, Args: map[string]hash.Hash{}}.ToEntity())
	v, err := Evaluate(byHash, NewScope(), DefaultBudget(), r.explicitCtx(tok, []entity.Entity{lam, body}, &writes))
	if err != nil || v != uint64(4242) {
		t.Fatalf("CX-8 control: the lambda by hash gave %v / %v; want S's value", v, err)
	}

	fromTree := mustE(types.ComputeLookupTreeData{Path: p}.ToEntity())
	apply := mustE(types.ComputeApplyData{Fn: fromTree.ContentHash, Args: map[string]hash.Hash{}}.ToEntity())
	v, err = Evaluate(apply, NewScope(), DefaultBudget(), r.explicitCtx(tok, []entity.Entity{fromTree, body}, &writes))
	if v == uint64(4242) {
		t.Fatal("CX-8: a closure read from the tree read S under the caller's capability")
	}
	if code := errCode(t, v, err); code != ErrNotFound {
		t.Fatalf("CX-8: got %v / %v; want %s (the body does not resolve without authority)", v, err, ErrNotFound)
	}
}

// CX-9: fib(20) by self-application → 6765, no depth error: the road the
// draft's guidance teaches works at depth with every reference by hash.
func TestCX9_SelfApplication(t *testing.T) {
	r := newComputeRig(t)
	tok := r.installToken()
	var sup []entity.Entity
	add := func(e entity.Entity) hash.Hash { sup = append(sup, e); r.put(e); return e.ContentHash }
	lit := func(v uint64) hash.Hash { return add(mustE(types.ComputeLiteralData{Value: v}.ToEntity())) }
	sc := func(n string) hash.Hash { return add(mustE(types.ComputeLookupScopeData{Name: n}.ToEntity())) }
	arith := func(op string, a, b hash.Hash) hash.Hash {
		return add(mustE(types.ComputeArithmeticData{Op: op, Left: a, Right: b}.ToEntity()))
	}
	self, n := sc("self"), sc("n")
	call := func(m uint64) hash.Hash {
		return add(mustE(types.ComputeApplyData{Fn: self, Args: map[string]hash.Hash{"self": self, "n": arith("sub", n, lit(m))}}.ToEntity()))
	}
	cond := add(mustE(types.ComputeCompareData{Op: "lte", Left: n, Right: lit(1)}.ToEntity()))
	body := add(mustE(types.ComputeIfData{Condition: cond, Then: n, Else: ptr(arith("add", call(1), call(2)))}.ToEntity()))
	fib := add(mustE(types.ComputeLambdaData{Params: []string{"self", "n"}, Body: body}.ToEntity()))
	f := sc("f")
	run := add(mustE(types.ComputeApplyData{Fn: f, Args: map[string]hash.Hash{"self": f, "n": lit(20)}}.ToEntity()))
	prog := mustE(types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "f", Value: fib}}, Body: run}.ToEntity())
	var writes []string
	v, err := Evaluate(prog, NewScope(), NewBudget(10_000_000, DefaultMaxDepth), r.explicitCtx(tok, sup, &writes))
	if err != nil {
		t.Fatalf("CX-9: %v", err)
	}
	if f, ok := toFloat64(v); !ok || f != 6765 {
		t.Fatalf("CX-9: fib(20) by self-application = %v (%T); want 6765", v, v)
	}
}

func ptr(h hash.Hash) *hash.Hash { return &h }
