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

// CX-11, as the road-and-memo proposal corrects it (DRAFT 1 R3, §6; Am. 1
// §9.4 adds the g = literal(42) arm, on the wire): let s =
// literal(42) in let f = lambda() s in apply(fn: lookup/tree(P), args: {g:
// f}); P holds lambda(g) apply(fn: g) → not_found, and the refused hash is
// P's lambda's body. Applying lookup/tree(P)'s closure resolves P's body by
// hash in a frame without authority, which no such frame put: CX-8's refusal,
// on CX-8's reason, before f is applied (py SA-PY-155). Code read from the
// tree resolves none of its own sub-expressions, so it applies nothing, and
// f's body is never looked up.
func TestCX11_PsBodyIsRefusedBeforeFIsApplied(t *testing.T) {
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
		t.Fatalf("CX-11: got %v / %v; want not_found at the closure body (road-and-memo proposal DRAFT 1 §6, Am. 1 §9.4)", v, err)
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

// §4.8's settled half of CX-11, by road (R1): a frame without authority that
// applies a closure that came by a road with authority restores the
// environment that closure captured, in flight (N4, its bindings ride it).
// The same bytes as data, a plain entity, are scope_unreachable there: the
// hash decides nothing.
func TestCX11_AClosureThatCameByARoadWithAuthorityHasItsBindingsRideIt(t *testing.T) {
	r := newComputeRig(t)
	env, sup := capturedEnvOf(t, r, 42)
	ctx := r.explicitCtx(r.installToken(), sup, new([]string))
	lam := sup[2]
	let := mustE(types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "x", Value: sup[0].ContentHash}}, Body: lam.ContentHash}.ToEntity())
	out, err := evaluate(let, NewScope(), DefaultBudget(), ctx)
	if err != nil {
		t.Fatal(err)
	}
	ent, cv, ok := closureOf(out)
	if !ok || cv == nil || !cv.road {
		t.Fatalf("a lambda evaluated in a frame with authority gave %T, want a closure that came by a road with authority", out)
	}
	var cd types.ComputeClosureData
	if err := ecf.Decode(ent.Data, &cd); err != nil || cd.Env == nil || *cd.Env != env {
		t.Fatalf("closure env %v, want %s", cd.Env, env)
	}

	none := ctx.withoutAuthority()
	sc, err := loadClosureEnv(ent, cv, none)
	if err != nil {
		t.Fatalf("a road closure's environment refused in a frame without authority: %v", err)
	}
	if v, ok := toFloat64(sc.Get("x")); !ok || v != 42 {
		t.Fatalf("binding x = %v; want 42", sc.Get("x"))
	}
	// The byte-identical closure as data: same hash, no road.
	if _, err := loadClosureEnv(ent, nil, none); errCode(t, nil, err) != ErrScopeUnreachable {
		t.Fatalf("the same bytes as data loaded the environment in a frame without authority: %v", err)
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
