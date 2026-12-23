package compute

import (
	"strings"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Rows CX-10…CX-12 of COMPUTE 3.41 §4.2 (arch -09-d §2): in a frame without
// authority, created_by_evaluation holds only for what a frame without
// authority put. Explicit eval, in process.

// capturedEnvOf evaluates `let x = literal(v) in lambda() x` and returns the
// closure's environment hash: what the same capture puts in any evaluation,
// computable from content alone.
func capturedEnvOf(t *testing.T, r *computeRig, v uint64) (hash.Hash, []entity.Entity) {
	t.Helper()
	lit := mustE(types.ComputeLiteralData{Value: v}.ToEntity())
	look := mustE(types.ComputeLookupScopeData{Name: "x"}.ToEntity())
	lam := mustE(types.ComputeLambdaData{Params: []string{}, Body: look.ContentHash}.ToEntity())
	let := mustE(types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "x", Value: lit.ContentHash}}, Body: lam.ContentHash}.ToEntity())
	var writes []string
	out, err := Evaluate(let, NewScope(), DefaultBudget(), r.explicitCtx(r.installToken(), []entity.Entity{lit, look, lam}, &writes))
	if err != nil {
		t.Fatal(err)
	}
	c, ok := out.(entity.Entity)
	if !ok || c.Type != types.TypeComputeClosure {
		t.Fatalf("not a closure: %T", out)
	}
	var cd types.ComputeClosureData
	if err := ecf.Decode(c.Data, &cd); err != nil || cd.Env == nil {
		t.Fatalf("closure env: %v", err)
	}
	return *cd.Env, []entity.Entity{lit, look, lam}
}

// CX-10, at go's reachable shape: the frame with authority captures a scope
// (let x = literal(7) in let f = lambda() x in lookup/tree(P)); P holds
// lookup/hash(H), H that scope's hash, which code without authority can
// compute from a guess at x → not_found. The scope is a compute type and the
// evaluation put it, so before 3.41 go's frame without authority resolved it.
func TestCX10_AFrameWithoutAuthorityDoesNotResolveWhatAFrameWithAuthorityPut(t *testing.T) {
	r := newComputeRig(t)
	h, sup := capturedEnvOf(t, r, 7)
	p := "/" + r.peer + "/app/p"
	r.bind(p, mustE(types.ComputeLookupHashData{Hash: h}.ToEntity()))

	lit, look, lam := sup[0], sup[1], sup[2]
	tree := mustE(types.ComputeLookupTreeData{Path: p}.ToEntity())
	inner := mustE(types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "f", Value: lam.ContentHash}}, Body: tree.ContentHash}.ToEntity())
	prog := mustE(types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "x", Value: lit.ContentHash}}, Body: inner.ContentHash}.ToEntity())
	var writes []string
	v, err := Evaluate(prog, NewScope(), DefaultBudget(), r.explicitCtx(r.installToken(), []entity.Entity{lit, look, lam, tree, inner}, &writes))
	if code := errCode(t, v, err); code != ErrNotFound {
		t.Fatalf("CX-10: code without authority resolved a scope the frame with authority captured: %v / %v; want %s", v, err, ErrNotFound)
	}

	// The same lookup from the frame with authority resolves it (created by
	// this evaluation): the refusal is the frame's, not the hash's.
	byHash := mustE(types.ComputeLookupHashData{Hash: h}.ToEntity())
	inner2 := mustE(types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "f", Value: lam.ContentHash}}, Body: byHash.ContentHash}.ToEntity())
	prog2 := mustE(types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "x", Value: lit.ContentHash}}, Body: inner2.ContentHash}.ToEntity())
	v, err = Evaluate(prog2, NewScope(), DefaultBudget(), r.explicitCtx(r.installToken(), []entity.Entity{lit, look, lam, byHash, inner2}, &writes))
	if code := errCode(t, v, err); err != nil || code != "" {
		t.Fatalf("CX-10 control: the frame with authority's own lookup gave %v / %v", v, err)
	}
}

// CX-10 as arch writes it: let k = construct(T, {v: 7}) in lookup/tree(P), P
// holding lookup/hash(H(k)) → not_found. At go a construct stays in flight
// (M3) and a let is no boundary, so nothing is put; the row holds, and its
// control (P building the same construct) is not reachable here.
func TestCX10_AsWritten_AConstructHashResolvesNothingWithoutAuthority(t *testing.T) {
	r := newComputeRig(t)
	seven := mustE(types.ComputeLiteralData{Value: uint64(7)}.ToEntity())
	k := mustE(entity.NewEntity("app/t", mustRaw(t, map[string]any{"v": uint64(7)})))
	p := "/" + r.peer + "/app/p"
	r.bind(p, mustE(types.ComputeLookupHashData{Hash: k.ContentHash}.ToEntity()))
	cons := mustE(types.ComputeConstructData{EntityType: "app/t", Fields: map[string]hash.Hash{"v": seven.ContentHash}}.ToEntity())
	tree := mustE(types.ComputeLookupTreeData{Path: p}.ToEntity())
	prog := mustE(types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "k", Value: cons.ContentHash}}, Body: tree.ContentHash}.ToEntity())
	var writes []string
	v, err := Evaluate(prog, NewScope(), DefaultBudget(), r.explicitCtx(r.installToken(), []entity.Entity{seven, cons, tree}, &writes))
	if code := errCode(t, v, err); code != ErrNotFound {
		t.Fatalf("CX-10: got %v / %v; want %s", v, err, ErrNotFound)
	}
}

// CX-11: let s = literal(42) in let f = lambda() s in
// apply(fn: lookup/tree(P), args: {g: f}); P holds lambda(g) apply(fn: g).
// Arch's row expects 42. Applying lookup/tree(P)'s closure resolves P's
// lambda's body by hash in a frame without authority, which no frame put:
// CX-8's refusal, on CX-8's reason, before f is applied (py SA-PY-155). go's
// -09-d asked whether f's body rides f; that question comes second and neither
// answer reaches 42. Pinned to the text until arch rules on CX-11 itself.
func TestCX11_AsWritten_PsBodyIsRefusedBeforeFIsApplied(t *testing.T) {
	r := newComputeRig(t)
	p := "/" + r.peer + "/app/p"
	gLook := mustE(types.ComputeLookupScopeData{Name: "g"}.ToEntity())
	gApply := mustE(types.ComputeApplyData{Fn: gLook.ContentHash, Args: map[string]hash.Hash{}}.ToEntity())
	r.put(gLook)
	r.put(gApply)
	r.bind(p, mustE(types.ComputeLambdaData{Params: []string{"g"}, Body: gApply.ContentHash}.ToEntity()))

	lit := mustE(types.ComputeLiteralData{Value: uint64(42)}.ToEntity())
	sLook := mustE(types.ComputeLookupScopeData{Name: "s"}.ToEntity())
	f := mustE(types.ComputeLambdaData{Params: []string{}, Body: sLook.ContentHash}.ToEntity())
	fLook := mustE(types.ComputeLookupScopeData{Name: "f"}.ToEntity())
	tree := mustE(types.ComputeLookupTreeData{Path: p}.ToEntity())
	apply := mustE(types.ComputeApplyData{Fn: tree.ContentHash, Args: map[string]hash.Hash{"g": fLook.ContentHash}}.ToEntity())
	inner := mustE(types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "f", Value: f.ContentHash}}, Body: apply.ContentHash}.ToEntity())
	prog := mustE(types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "s", Value: lit.ContentHash}}, Body: inner.ContentHash}.ToEntity())
	var writes []string
	v, err := Evaluate(prog, NewScope(), DefaultBudget(), r.explicitCtx(r.installToken(), []entity.Entity{lit, sLook, f, fLook, tree, apply, inner}, &writes))
	if code := errCode(t, v, err); code != ErrNotFound || !strings.Contains(err.Error(), "closure body") {
		t.Fatalf("CX-11: got %v / %v; want not_found at the closure body (3.41 §4.8 as written)", v, err)
	}
	// Which body (py SA-PY-155): P's lambda's, resolved by hash in the frame
	// without authority that applies lookup/tree(P)'s closure, as CX-8 refuses
	// it. That comes before f is applied, so f's body is never looked up and
	// no ruling on whether it rides f reaches 42.
	if !strings.Contains(err.Error(), gApply.ContentHash.String()) {
		t.Fatalf("CX-11: refused %v; want P's body %s refused", err, gApply.ContentHash)
	}
	if strings.Contains(err.Error(), sLook.ContentHash.String()) {
		t.Fatalf("CX-11: f's body %s was looked up; P's body refuses first", sLook.ContentHash)
	}
}

// §4.8's settled half of CX-11: a frame without authority that applies a
// closure in the authorized set admits that closure's environment (N4, its
// bindings ride it); the same environment under a closure outside the set is
// scope_unreachable.
func TestCX11_AnAuthorizedClosuresBindingsRideIt(t *testing.T) {
	r := newComputeRig(t)
	env, sup := capturedEnvOf(t, r, 42)
	ctx := r.explicitCtx(r.installToken(), sup, new([]string))
	// The frame with authority captures env and builds the closure over it.
	lam := sup[2]
	let := mustE(types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "x", Value: sup[0].ContentHash}}, Body: lam.ContentHash}.ToEntity())
	out, err := Evaluate(let, NewScope(), DefaultBudget(), ctx)
	if err != nil {
		t.Fatal(err)
	}
	authorized := out.(entity.Entity)
	other := mustE(types.ComputeClosureData{Params: []string{"unused"}, Body: lam.ContentHash, Env: &env}.ToEntity())

	none := ctx.withoutAuthority()
	sc, err := LoadClosureScope(authorized, env, none)
	if err != nil {
		t.Fatalf("authorized closure's environment refused in a frame without authority: %v", err)
	}
	if v, ok := toFloat64(sc.Get("x")); !ok || v != 42 {
		t.Fatalf("binding x = %v; want 42", sc.Get("x"))
	}
	if _, err := LoadClosureScope(other, env, none); errCode(t, nil, err) != ErrScopeUnreachable {
		t.Fatalf("a closure outside the authorized set loaded the environment: %v", err)
	}
}

// CX-12: let c = lookup/tree(P) in let h = lambda() apply(fn: c) in
// apply(fn: h); P holds CX-8's lambda (its body reads S) → CX-8's error, S
// unread, W unwritten. Capturing c in h's scope authorizes nothing.
func TestCX12_CapturingAClosureAuthorizesNothing(t *testing.T) {
	r := newComputeRig(t)
	tok := r.installToken()
	p := "/" + r.peer + "/app/p"
	s := "/" + r.peer + "/app/s"
	r.bind(s, mustE(types.ComputeLiteralData{Value: uint64(4242)}.ToEntity()))
	body := mustE(types.ComputeLookupTreeData{Path: s}.ToEntity())
	r.put(body)
	r.bind(p, mustE(types.ComputeLambdaData{Params: []string{}, Body: body.ContentHash}.ToEntity()))

	tree := mustE(types.ComputeLookupTreeData{Path: p}.ToEntity())
	cLook := mustE(types.ComputeLookupScopeData{Name: "c"}.ToEntity())
	applyC := mustE(types.ComputeApplyData{Fn: cLook.ContentHash, Args: map[string]hash.Hash{}}.ToEntity())
	h := mustE(types.ComputeLambdaData{Params: []string{}, Body: applyC.ContentHash}.ToEntity())
	hLook := mustE(types.ComputeLookupScopeData{Name: "h"}.ToEntity())
	applyH := mustE(types.ComputeApplyData{Fn: hLook.ContentHash, Args: map[string]hash.Hash{}}.ToEntity())
	inner := mustE(types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "h", Value: h.ContentHash}}, Body: applyH.ContentHash}.ToEntity())
	prog := mustE(types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "c", Value: tree.ContentHash}}, Body: inner.ContentHash}.ToEntity())
	var writes []string
	v, err := Evaluate(prog, NewScope(), DefaultBudget(), r.explicitCtx(tok, []entity.Entity{tree, cLook, applyC, h, hLook, applyH, inner, body}, &writes))
	if fv, ok := toFloat64(v); ok && fv == 4242 {
		t.Fatal("CX-12: a closure captured in a scope read S under the caller's capability")
	}
	if len(writes) != 0 {
		t.Fatalf("CX-12: wrote %v", writes)
	}
	if code := errCode(t, v, err); code != ErrNotFound {
		t.Fatalf("CX-12: got %v / %v; want CX-8's %s", v, err, ErrNotFound)
	}
}

func mustRaw(t *testing.T, v any) []byte {
	t.Helper()
	b, err := ecf.Encode(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// CX-10's guess, through a closure value (go -09-f to arch; rust -09-d §1.1
// found its own road to the same oracle). Code that can bind P stores a
// compute/closure whose env is a scope the frame with authority captures,
// guessed from content (CX-10's H), and whose params and body copy the
// caller's lambda. A right guess makes it byte-identical to the caller's own
// closure f, so its hash is in the authorized set (§4.8 rule 3) and the
// caller's apply(lookup/tree(P)) runs it WITH authority: x's value comes back.
// A wrong guess runs without authority: scope_unreachable. The two answers
// confirm the guess. Rule 3 says a closure read from the tree runs with none
// and also keys authority by hash; under content addressing the two collide.
// A hash taint only moves the oracle (the caller's own f then fails on a right
// guess), so go holds the text and routes it. Pinned as written; flips when
// arch rules.
func TestCX10_AsWritten_ATreeReadClosureThatReproducesAnAuthorizedOneRunsWithAuthority(t *testing.T) {
	r := newComputeRig(t)
	right, sup := capturedEnvOf(t, r, 7)
	wrong, _ := capturedEnvOf(t, newComputeRig(t), 8)
	lit, look, lam := sup[0], sup[1], sup[2]
	run := func(env hash.Hash, path string) (interface{}, error) {
		p := "/" + r.peer + "/app/" + path
		r.bind(p, mustE(types.ComputeClosureData{Params: []string{}, Body: look.ContentHash, Env: &env}.ToEntity()))
		tree := mustE(types.ComputeLookupTreeData{Path: p}.ToEntity())
		apply := mustE(types.ComputeApplyData{Fn: tree.ContentHash, Args: map[string]hash.Hash{}}.ToEntity())
		inner := mustE(types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "f", Value: lam.ContentHash}}, Body: apply.ContentHash}.ToEntity())
		prog := mustE(types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "x", Value: lit.ContentHash}}, Body: inner.ContentHash}.ToEntity())
		var writes []string
		return Evaluate(prog, NewScope(), DefaultBudget(), r.explicitCtx(r.installToken(), []entity.Entity{lit, look, lam, tree, apply, inner}, &writes))
	}
	v, err := run(right, "right")
	if fv, ok := toFloat64(v); !ok || fv != 7 || err != nil {
		t.Fatalf("right guess: got %v / %v; as written it runs with authority and answers 7. If this moved, arch has ruled: flip the row", v, err)
	}
	v, err = run(wrong, "wrong")
	if code := errCode(t, v, err); code != ErrScopeUnreachable {
		t.Fatalf("wrong guess: got %v / %v; want %s", v, err, ErrScopeUnreachable)
	}
}
