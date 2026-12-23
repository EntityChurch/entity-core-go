package compute

import (
	"errors"
	"strings"
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Rows CX-13 and CX-14, and R1 itself, of the road-and-memo proposal
// (PROPOSAL-EXTENSION-COMPUTE-A-CLOSURE-S-AUTHORITY-FOLLOWS-ITS-ROAD-NEVER-ITS-
// BYTES-AND-A-MEMO-NEVER-CROSSES-AN-AUTHORITY, DRAFT 1 §6 as its Am. 1 §9.4
// restates them), in process at the evaluating peer. CX-13 and CX-14 have two
// arms that must answer the same value, compared whole (Am. 1 §9.3: one code,
// and diagnostics that differ in nothing but hashes the input carries), so
// each test compares the arms to each other as well as to the expected code.

// computeErrOf is the compute/error an evaluation answered, in either form.
func computeErrOf(v any, err error) *ComputeError {
	var ce *ComputeError
	if errors.As(err, &ce) {
		return ce
	}
	if ce, ok := computeErrorFromValue(v); ok {
		return ce
	}
	return nil
}

// sameAnswer reports whether two arms answered the same compute/error,
// compared whole (Am. 1 §9.3, §9.4's preamble; core §6.8): the same code,
// and the same diagnostics (message, at, expression) once each arm's own
// input hash is named alike. A message that told a held environment from
// one not held would be the oracle the one-code rule closes.
func sameAnswer(t *testing.T, a, b *ComputeError, aHash, bHash hash.Hash) {
	t.Helper()
	if a == nil || b == nil {
		t.Fatalf("an arm answered no compute/error: %v / %v", a, b)
	}
	mask := func(s string, h hash.Hash) string { return strings.ReplaceAll(s, h.String(), "<env>") }
	if a.Code != b.Code || mask(a.At, aHash) != mask(b.At, bHash) {
		t.Fatalf("the arms answered differently: %q at %q vs %q at %q", a.Code, a.At, b.Code, b.At)
	}
	if am, bm := mask(a.Message, aHash), mask(b.Message, bHash); am != bm {
		t.Fatalf("the arms' diagnostics differ: %q vs %q", am, bm)
	}
	ownA, ownB := a.Expression == aHash, b.Expression == bHash
	if ownA != ownB || (!ownA && a.Expression != b.Expression) {
		t.Fatalf("the arms' expression diagnostics differ: %s vs %s", a.Expression, b.Expression)
	}
}

// cx13Fixture binds at path a compute/closure whose params and body are the
// caller's f's (lambda() lookup/scope("x")) and whose env is env.
type cx13Fixture struct {
	r              *computeRig
	lit, look, lam entity.Entity
}

func newCX13Fixture(t *testing.T) (*cx13Fixture, hash.Hash, hash.Hash) {
	r := newComputeRig(t)
	right, sup := capturedEnvOf(t, r, 7)
	wrong, _ := capturedEnvOf(t, newComputeRig(t), 8)
	if right == wrong {
		t.Fatal("fixture: the two guesses capture one scope")
	}
	return &cx13Fixture{r: r, lit: sup[0], look: sup[1], lam: sup[2]}, right, wrong
}

func (f *cx13Fixture) bindP(name string, env hash.Hash) string {
	p := "/" + f.r.peer + "/app/" + name
	f.r.bind(p, mustE(types.ComputeClosureData{Params: []string{}, Body: f.look.ContentHash, Env: &env}.ToEntity()))
	return p
}

// run evaluates let x = literal(7) in let f = lambda() x in <body(f)> with
// a fresh evaluation context.
func (f *cx13Fixture) run(t *testing.T, body entity.Entity, more ...entity.Entity) (interface{}, error) {
	inner := mustE(types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "f", Value: f.lam.ContentHash}}, Body: body.ContentHash}.ToEntity())
	prog := mustE(types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "x", Value: f.lit.ContentHash}}, Body: inner.ContentHash}.ToEntity())
	sup := append([]entity.Entity{f.lit, f.look, f.lam, body, inner}, more...)
	var writes []string
	return Evaluate(prog, NewScope(), DefaultBudget(), f.r.explicitCtx(f.r.installToken(), sup, &writes))
}

// CX-13: the caller evaluates let x = literal(7) in let f = lambda()
// lookup/scope("x") in apply(fn: lookup/tree(P), args: {}). Arm A: P holds a
// compute/closure whose params and body are f's and whose env is the hash of
// compute/scope {x: 7}, byte-identical to f. Arm B: env {x: 8}. Both arms
// answer the same value, scope_unreachable; neither answers 7. Control: arm
// A's P bound, the caller's own f still answers 7.
//
// This was TestCX10_AsWritten_ATreeReadClosureThatReproducesAnAuthorizedOne
// RunsWithAuthority, which pinned the leak as 3.41 wrote it (arm A answered
// 7). R1 closes it: the closure came as data, so its bytes decide nothing.
func TestCX13_ATreeReadClosureThatReproducesTheCallersOwnRunsWithNoAuthority(t *testing.T) {
	f, right, wrong := newCX13Fixture(t)
	arm := func(name string, env hash.Hash) (interface{}, error) {
		tree := mustE(types.ComputeLookupTreeData{Path: f.bindP(name, env)}.ToEntity())
		apply := mustE(types.ComputeApplyData{Fn: tree.ContentHash, Args: map[string]hash.Hash{}}.ToEntity())
		return f.run(t, apply, tree)
	}
	va, ea := arm("cx13-a", right)
	vb, eb := arm("cx13-b", wrong)
	for _, v := range []interface{}{va, vb} {
		if fv, ok := toFloat64(v); ok && fv == 7 {
			t.Fatal("CX-13: a tree-read closure byte-identical to the caller's f ran with the caller's authority and answered 7")
		}
	}
	a, b := computeErrOf(va, ea), computeErrOf(vb, eb)
	sameAnswer(t, a, b, right, wrong)
	if a.Code != ErrScopeUnreachable {
		t.Fatalf("CX-13: both arms answered %q; want %s", a.Code, ErrScopeUnreachable)
	}

	// Control: arm A's closure arrives first, then the caller applies its
	// own f: 7. A taint by hash fails here.
	tree := mustE(types.ComputeLookupTreeData{Path: f.bindP("cx13-ctl", right)}.ToEntity())
	fLook := mustE(types.ComputeLookupScopeData{Name: "f"}.ToEntity())
	applyF := mustE(types.ComputeApplyData{Fn: fLook.ContentHash, Args: map[string]hash.Hash{}}.ToEntity())
	ctl := mustE(types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "c", Value: tree.ContentHash}}, Body: applyF.ContentHash}.ToEntity())
	v, err := f.run(t, ctl, tree, fLook, applyF)
	if fv, ok := toFloat64(v); !ok || fv != 7 || err != nil {
		t.Fatalf("CX-13 control: the caller's own f after a byte-identical value arrived gave %v / %v; want 7", v, err)
	}
}

// CX-14: the same through a captured scope. let x = literal(7) in let f =
// lambda() lookup/scope("x") in let c = lookup/tree(P) in let h = lambda()
// apply(fn: c, args: {}) in apply(fn: h, args: {}); arms A and B as CX-13 →
// the same value, scope_unreachable. Control: h = lambda() apply(fn: f), arm
// A's P → 7. Restoring c from h's stored scope by hash would hand it f's
// authority (arm A answers 7): the road is kept, never recomputed.
func TestCX14_ATreeReadClosureCapturedInAScopeKeepsItsRoad(t *testing.T) {
	f, right, wrong := newCX13Fixture(t)
	run := func(name string, env hash.Hash, applied string) (interface{}, error) {
		tree := mustE(types.ComputeLookupTreeData{Path: f.bindP(name, env)}.ToEntity())
		look := mustE(types.ComputeLookupScopeData{Name: applied}.ToEntity())
		applyIn := mustE(types.ComputeApplyData{Fn: look.ContentHash, Args: map[string]hash.Hash{}}.ToEntity())
		h := mustE(types.ComputeLambdaData{Params: []string{}, Body: applyIn.ContentHash}.ToEntity())
		hLook := mustE(types.ComputeLookupScopeData{Name: "h"}.ToEntity())
		applyH := mustE(types.ComputeApplyData{Fn: hLook.ContentHash, Args: map[string]hash.Hash{}}.ToEntity())
		letH := mustE(types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "h", Value: h.ContentHash}}, Body: applyH.ContentHash}.ToEntity())
		letC := mustE(types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "c", Value: tree.ContentHash}}, Body: letH.ContentHash}.ToEntity())
		return f.run(t, letC, tree, look, applyIn, h, hLook, applyH, letH)
	}
	va, ea := run("cx14-a", right, "c")
	vb, eb := run("cx14-b", wrong, "c")
	for _, v := range []interface{}{va, vb} {
		if fv, ok := toFloat64(v); ok && fv == 7 {
			t.Fatal("CX-14: a tree-read closure captured in h's scope came back with f's authority and answered 7")
		}
	}
	a, b := computeErrOf(va, ea), computeErrOf(vb, eb)
	sameAnswer(t, a, b, right, wrong)
	if a.Code != ErrScopeUnreachable {
		t.Fatalf("CX-14: both arms answered %q; want %s", a.Code, ErrScopeUnreachable)
	}
	v, err := run("cx14-ctl", right, "f")
	if fv, ok := toFloat64(v); !ok || fv != 7 || err != nil {
		t.Fatalf("CX-14 control: h = lambda() apply(fn: f) gave %v / %v; want 7", v, err)
	}
}

// R1: a closure built in a frame without authority comes by no road, so
// even a frame with authority that applies it runs it with none.
func TestRoad_ALambdaBuiltWithoutAuthorityHasNoRoad(t *testing.T) {
	r := newComputeRig(t)
	ctx := r.explicitCtx(r.installToken(), nil, new([]string))
	ctx.beginEvaluation()
	one := mustE(types.ComputeLiteralData{Value: uint64(1)}.ToEntity())
	lam := mustE(types.ComputeLambdaData{Params: []string{}, Body: one.ContentHash}.ToEntity())
	out, err := evalLambda(lam, NewScope(), ctx.withoutAuthority())
	if err != nil {
		t.Fatal(err)
	}
	_, cv, ok := closureOf(out)
	if !ok || cv == nil || cv.road {
		t.Fatalf("a lambda in a frame without authority gave %+v; want a closure with no road", out)
	}
	if closureFrame(cv, ctx) == ctx {
		t.Fatal("a frame with authority applying a closure with no road ran it with authority")
	}
	out, err = evalLambda(lam, NewScope(), ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, cv, _ := closureOf(out); cv == nil || !cv.road || closureFrame(cv, ctx) != ctx {
		t.Fatal("control: a lambda built in a frame with authority does not run with it")
	}
}
