package compute

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// The road-and-memo proposal's Amendment 1 (§9), in process at the
// evaluating peer: the road belongs to the value in flight wherever N1
// places it (§9.1, SA-PY-164, CX-17), every captured binding is restored as
// it was bound, values included (§9.1, R-C2), and a closure as an
// entity-native result is returned as-is (§9.1, A-RD-1 (4), CX-18); and an
// environment this evaluation did not capture admits each binding as §4.2
// does, N4 holding only for what this evaluation created (§9.2, R-C1).

// cx17Prog is let x = 7 in let f = lambda() x in let r = construct(T, {g:
// f}) in <body>, with the entities body needs supplied.
func cx17Run(t *testing.T, f *cx13Fixture, body entity.Entity, more ...entity.Entity) (interface{}, error) {
	t.Helper()
	fLook := mustE(types.ComputeLookupScopeData{Name: "f"}.ToEntity())
	con := mustE(types.ComputeConstructData{EntityType: "app/cx17-holder", Fields: map[string]hash.Hash{"g": fLook.ContentHash}}.ToEntity())
	letR := mustE(types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "r", Value: con.ContentHash}}, Body: body.ContentHash}.ToEntity())
	return f.run(t, letR, append([]entity.Entity{fLook, con, body}, more...)...)
}

// applyFieldG is apply(fn: field(r, "g"), args: {}) and what it reaches.
func applyFieldG() (entity.Entity, []entity.Entity) {
	rLook := mustE(types.ComputeLookupScopeData{Name: "r"}.ToEntity())
	fld := mustE(types.ComputeFieldData{Name: "g", Entity: rLook.ContentHash}.ToEntity())
	app := mustE(types.ComputeApplyData{Fn: fld.ContentHash, Args: map[string]hash.Hash{}}.ToEntity())
	return app, []entity.Entity{rLook, fld}
}

func wantSeven(t *testing.T, what string, v interface{}, err error) {
	t.Helper()
	if fv, ok := toFloat64(v); !ok || fv != 7 || err != nil {
		t.Fatalf("%s gave %v / %v; want 7", what, v, err)
	}
}

// CX-17 (Am. 1 §9.4): a closure put into a record by construct and taken
// out by field keeps its road: 7. Control: apply(fn: f) in place of the
// last step: 7.
//
// Mutation: `fields[entry.Key] = unroad(value)` in evalConstruct → the
// closure comes out as data and runs with none: scope_unreachable.
func TestCX17_AClosureThroughARecordKeepsItsRoad(t *testing.T) {
	f, _, _ := newCX13Fixture(t)
	app, more := applyFieldG()
	v, err := cx17Run(t, f, app, more...)
	wantSeven(t, "CX-17: apply(fn: field(r, \"g\"))", v, err)

	fLook := mustE(types.ComputeLookupScopeData{Name: "f"}.ToEntity())
	applyF := mustE(types.ComputeApplyData{Fn: fLook.ContentHash, Args: map[string]hash.Hash{}}.ToEntity())
	v, err = cx17Run(t, f, applyF)
	wantSeven(t, "CX-17 control: apply(fn: f)", v, err)
}

// CX-17's arm through a captured scope (go's, proposed; Am. 1 §9.1 *the
// road is kept*, R-C2): let h = lambda() apply(fn: field(r, "g")) captures
// r, and h's environment restores r as it was bound, the record in flight
// with the closure and its road in it: 7. Control: h = lambda() apply(fn:
// f): 7.
//
// Mutation: restore r from the materialized record (captureScope binding
// the stored form, as go did until Am. 1) → field yields a bare hash and
// apply answers type_mismatch.
func TestCX17b_AClosureInARecordKeepsItsRoadThroughACapturedScope(t *testing.T) {
	f, _, _ := newCX13Fixture(t)
	viaH := func(inner entity.Entity, more ...entity.Entity) (interface{}, error) {
		h := mustE(types.ComputeLambdaData{Params: []string{}, Body: inner.ContentHash}.ToEntity())
		hLook := mustE(types.ComputeLookupScopeData{Name: "h"}.ToEntity())
		applyH := mustE(types.ComputeApplyData{Fn: hLook.ContentHash, Args: map[string]hash.Hash{}}.ToEntity())
		letH := mustE(types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "h", Value: h.ContentHash}}, Body: applyH.ContentHash}.ToEntity())
		return cx17Run(t, f, letH, append([]entity.Entity{inner, h, hLook, applyH}, more...)...)
	}
	app, more := applyFieldG()
	v, err := viaH(app, more...)
	wantSeven(t, "CX-17b: h = lambda() apply(fn: field(r, \"g\"))", v, err)

	fLook := mustE(types.ComputeLookupScopeData{Name: "f"}.ToEntity())
	applyF := mustE(types.ComputeApplyData{Fn: fLook.ContentHash, Args: map[string]hash.Hash{}}.ToEntity())
	v, err = viaH(applyF, fLook)
	wantSeven(t, "CX-17b control: h = lambda() apply(fn: f)", v, err)
}

// R-C2 (Am. 1 §9.1): load_scope of an environment this evaluation captured
// returns every binding as it was bound, values included, each with its
// road, never a binding decoded again from the stored scope. A value-kind
// binding that holds a closure keeps it, road and environment; a record
// stays the record in flight; a plain value is the value that was bound.
// What is stored is N1's form (Am. 2 §10.2, CX-19): the closure an array
// holds as its bare hash, never inlined, and the record as its materialized
// hash.
//
// Mutation: restore value-kind bindings from the stored encoding (go until
// Am. 1) → arr[0] comes back as decoded data, not a closure with its road.
func TestRC2_EveryCapturedBindingIsRestoredAsBound(t *testing.T) {
	cs := store.NewMemoryContentStore()
	one := mustE(types.ComputeLiteralData{Value: uint64(1)}.ToEntity())
	c := mustE(types.ComputeClosureData{Params: []string{}, Body: one.ContentHash}.ToEntity())
	inner := &closureValue{ent: c, road: true, env: NewScope()}
	rec := &constructedValue{entityType: "app/rc2", fields: map[string]interface{}{"g": inner}}
	sc := NewScope()
	sc.Set("arr", []interface{}{inner, uint64(3)})
	sc.Set("n", int64(-5))
	sc.Set("rec", rec)
	sc.Set("c", inner)

	stored, env, err := captureScope(sc, cs)
	if err != nil {
		t.Fatal(err)
	}
	arr, ok := env.Get("arr").([]interface{})
	if !ok || len(arr) != 2 || arr[0] != interface{}(inner) {
		t.Fatalf("arr restored as %#v; want the array as bound, its closure in flight with its road", env.Get("arr"))
	}
	if n, ok := env.Get("n").(int64); !ok || n != -5 {
		t.Fatalf("n restored as %#v; want int64(-5) as bound", env.Get("n"))
	}
	if got, ok := env.Get("rec").(*constructedValue); !ok || got != rec {
		t.Fatalf("rec restored as %#v; want the record in flight as bound", env.Get("rec"))
	}
	if got, ok := env.Get("c").(*closureValue); !ok || got != inner || !got.road {
		t.Fatalf("c restored as %#v; want the closure with its road", env.Get("c"))
	}

	// What is stored: the closure the array holds by its bare hash (N1, at
	// any depth; go inlined it until 2026-12-10), the record materialized and
	// referenced by hash, no road.
	var sd types.ComputeScopeData
	if err := ecf.Decode(stored.Data, &sd); err != nil {
		t.Fatal(err)
	}
	if b := sd.Bindings["rec"]; b.Kind != types.ScopeBindingKindEntity || b.EntityHash == nil {
		t.Fatalf("rec stored as %+v; want kind entity by hash", b)
	}
	if b := sd.Bindings["arr"]; b.Kind != types.ScopeBindingKindValue {
		t.Fatalf("arr stored as %+v; want kind value", b)
	}
	want, _ := ecf.Encode([]interface{}{c.ContentHash, uint64(3)})
	if got, _ := ecf.Encode(sd.Bindings["arr"].Value); string(got) != string(want) {
		t.Fatalf("arr's value is stored as %x; want [c's bare hash, 3] (N1: a closure an array holds is referenced by hash, never inlined)", got)
	}
	if _, ok := cs.Get(c.ContentHash); !ok {
		t.Fatal("the closure the array names by hash is not held")
	}
	if b := sd.Bindings["c"]; b.Kind != types.ScopeBindingKindEntity || b.EntityHash == nil || *b.EntityHash != c.ContentHash {
		t.Fatalf("c stored as %+v; want kind entity, the closure's hash", b)
	}
}

// CX-18 (Am. 1 §9.4; A-RD-1 (4)): an entity-native handler whose recorded
// expression evaluates to lambda() literal(1) answers 200 with the
// compute/closure entity, materialized, never 400 invalid_expression.
// Control: the same handler over literal(1): 200 with the wrapped 1.
//
// Mutation: answer a closure result 400 invalid_expression in
// EvaluateAtPath → the first arm reads 400.
func TestCX18_AClosureAsAnEntityNativeResultIsReturnedAsIs(t *testing.T) {
	one := mustE(types.ComputeLiteralData{Value: uint64(1)}.ToEntity())
	run := func(t *testing.T, expr entity.Entity, more ...entity.Entity) *handler.Response {
		t.Helper()
		cs := store.NewMemoryContentStore()
		li := store.NewMemoryLocationIndex()
		exprPath := "/peer1/app/handler/expr"
		exprHash := mustPut(t, cs, expr)
		for _, e := range more {
			mustPut(t, cs, e)
		}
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
		resp, err := NewHandler(nil).EvaluateAtPath(context.Background(), exprPath,
			&handler.Request{Path: "app/handler", Operation: "process", Context: hctx})
		if err != nil {
			t.Fatalf("EvaluateAtPath: %v", err)
		}
		return resp
	}

	lam := mustE(types.ComputeLambdaData{Params: []string{}, Body: one.ContentHash}.ToEntity())
	resp := run(t, lam, one)
	if resp.Status != 200 || resp.Result.Type != types.TypeComputeClosure {
		t.Fatalf("CX-18: a handler over lambda() literal(1) answered %d %s; want 200 with the compute/closure entity", resp.Status, resp.Result.Type)
	}
	var cd types.ComputeClosureData
	if err := ecf.Decode(resp.Result.Data, &cd); err != nil || cd.Body != one.ContentHash || len(cd.Params) != 0 {
		t.Fatalf("CX-18: the closure returned is %+v (%v); want one closing over literal(1)", cd, err)
	}

	resp = run(t, one)
	if resp.Status != 200 {
		t.Fatalf("CX-18 control: a handler over literal(1) answered %d; want 200", resp.Status)
	}
	var v uint64
	if err := ecf.Decode(resp.Result.Data, &v); err != nil || v != 1 {
		t.Fatalf("CX-18 control: result %s %v (%v); want the wrapped primitive 1", resp.Result.Type, v, err)
	}
}

// R-C1 (Am. 1 §9.2): N4 holds only for what this evaluation created. Any
// other environment is admitted as §4.2 admits a hash in the frame that
// loads it, and in a frame without authority that is only what such a frame
// put (§4.8): a tree-read closure whose environment the caller supplies in
// included still answers scope_unreachable, exactly as when it supplies
// nothing.
//
// Mutation: carry the request's included into withoutAuthority's frame →
// admitScopeEntity admits the supplied environment, and the answer moves to
// not_found at the closure's body.
func TestRC1_AFrameWithoutAuthorityAdmitsNoSuppliedEnvironment(t *testing.T) {
	f, right, _ := newCX13Fixture(t)
	env, ok := f.r.cs.Get(right)
	if !ok {
		t.Fatal("fixture: the captured scope is not held")
	}
	tree := mustE(types.ComputeLookupTreeData{Path: f.bindP("rc1", right)}.ToEntity())
	apply := mustE(types.ComputeApplyData{Fn: tree.ContentHash, Args: map[string]hash.Hash{}}.ToEntity())
	bare := computeErrOf(f.run(t, apply, tree))
	supplied := computeErrOf(f.run(t, apply, tree, env, f.lit))
	sameAnswer(t, bare, supplied, right, right)
	if supplied.Code != ErrScopeUnreachable {
		t.Fatalf("R-C1: a supplied environment in a frame without authority answered %q; want %s", supplied.Code, ErrScopeUnreachable)
	}
}
