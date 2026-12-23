package compute

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Rows CX-15 and CX-16 of the road-and-memo proposal (DRAFT 1 §6, R2, as
// its Am. 1 §9.4 restates them, tier-neutral: R-C5): a memo entry is reused
// only within the evaluation that made it, in a frame of the same kind. The
// rows test the memo, never the tier; Tier 0 is driven here, in process,
// where the harness can arm the allowance, and Tier 1's *supplied* both here
// and on the wire. go's evaluator keeps no memo table, so R2 moves nothing here;
// these rows hold that, and go red under any memo that crosses an authority.

// heldSecret puts a non-compute entity the content store holds and no tree
// path binds: only Tier 0 (content_store_access) admits it.
func heldSecret(r *computeRig) entity.Entity {
	e := mustE(entity.NewEntity("app/cx-secret", mustRawAny(map[string]any{"v": uint64(4242)})))
	r.put(e)
	return e
}

func mustRawAny(v any) []byte {
	b, err := ecf.Encode(v)
	if err != nil {
		panic(err)
	}
	return b
}

// CX-15: a memo across frame kinds. The caller, with content_store_access,
// evaluates let a = lookup/hash(H) in lookup/tree(P), where lookup/hash(H) is
// evaluated in an empty scope; P holds a byte-identical lookup/hash(H) →
// not_found. Controls: P holding literal(1) → 1; the caller's own
// lookup/hash(H) resolves. Tree-read code runs in an empty scope (§4.8 rule
// 2), so a memo keyed (expression, scope) alone hands it H.
func TestCX15_AMemoEntryIsNotServedToAFrameOfAnotherKind(t *testing.T) {
	r := newComputeRig(t)
	secret := heldSecret(r)
	byHash := mustE(types.ComputeLookupHashData{Hash: secret.ContentHash}.ToEntity())
	run := func(name string, atP entity.Entity, body func(tree entity.Entity) (entity.Entity, []entity.Entity)) (interface{}, error) {
		p := "/" + r.peer + "/app/" + name
		r.bind(p, atP)
		tree := mustE(types.ComputeLookupTreeData{Path: p}.ToEntity())
		b, more := body(tree)
		prog := mustE(types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "a", Value: byHash.ContentHash}}, Body: b.ContentHash}.ToEntity())
		ctx := r.explicitCtx(r.installToken(), append([]entity.Entity{byHash, tree, b}, more...), new([]string))
		ctx.HasContentStoreAccess = true
		return Evaluate(prog, NewScope(), DefaultBudget(), ctx)
	}
	asIs := func(tree entity.Entity) (entity.Entity, []entity.Entity) { return tree, nil }

	v, err := run("cx15", byHash, asIs)
	if e, ok := v.(entity.Entity); ok && e.ContentHash == secret.ContentHash {
		t.Fatal("CX-15: tree-read code was served H, which a frame with authority resolved, from a memo")
	}
	if code := errCode(t, v, err); code != ErrNotFound {
		t.Fatalf("CX-15: got %v / %v; want %s", v, err, ErrNotFound)
	}

	one := mustE(types.ComputeLiteralData{Value: uint64(1)}.ToEntity())
	v, err = run("cx15-ctl", one, asIs)
	if fv, ok := toFloat64(v); !ok || fv != 1 || err != nil {
		t.Fatalf("CX-15 control: P holding literal(1) gave %v / %v; want 1", v, err)
	}
	aLook := mustE(types.ComputeLookupScopeData{Name: "a"}.ToEntity())
	v, err = run("cx15-ctl2", one, func(entity.Entity) (entity.Entity, []entity.Entity) { return aLook, nil })
	if e, ok := v.(entity.Entity); !ok || e.ContentHash != secret.ContentHash || err != nil {
		t.Fatalf("CX-15 control: the caller's own lookup/hash(H) gave %v / %v; want H", v, err)
	}
}

// CX-16: a memo across evaluations. Principal A, whose entry carries
// content_store_access, evaluates lookup/hash(H); then principal B, whose
// entry carries none, evaluates the byte-identical expression on the same
// peer → not_found. Control: B with content_store_access resolves H.
func TestCX16_AMemoEntryIsNotServedToAnotherEvaluation(t *testing.T) {
	r := newComputeRig(t)
	secret := heldSecret(r)
	byHash := mustE(types.ComputeLookupHashData{Hash: secret.ContentHash}.ToEntity())
	eval := func(access bool) (interface{}, error) {
		ctx := r.explicitCtx(r.installToken(), []entity.Entity{byHash}, new([]string))
		ctx.HasContentStoreAccess = access
		return Evaluate(byHash, NewScope(), DefaultBudget(), ctx)
	}
	if v, err := eval(true); err != nil {
		t.Fatalf("CX-16: A with content_store_access: %v", err)
	} else if e, ok := v.(entity.Entity); !ok || e.ContentHash != secret.ContentHash {
		t.Fatalf("CX-16: A with content_store_access got %v; want H", v)
	}
	v, err := eval(false)
	if e, ok := v.(entity.Entity); ok && e.ContentHash == secret.ContentHash {
		t.Fatal("CX-16: B, with no content_store_access, was served the H A resolved")
	}
	if code := errCode(t, v, err); code != ErrNotFound {
		t.Fatalf("CX-16: B got %v / %v; want %s", v, err, ErrNotFound)
	}
	if v, err := eval(true); err != nil {
		t.Fatalf("CX-16 control: B with content_store_access: %v", err)
	} else if e, ok := v.(entity.Entity); !ok || e.ContentHash != secret.ContentHash {
		t.Fatalf("CX-16 control: B with content_store_access got %v; want H", v)
	}
}

// CX-15 and CX-16 at Tier 1's *supplied* (Am. 1 §9.4, R-C5), as the wire
// rows drive them: H is a compute/literal bound at no path, admitted only
// because the evaluation supplies it in included. A frame without authority
// admits nothing supplied (§4.8), and another evaluation that does not
// supply H does not have it.
func TestCX15_CX16_TierOneSupplied(t *testing.T) {
	r := newComputeRig(t)
	h := mustE(types.ComputeLiteralData{Value: "cx15-cx16 H"}.ToEntity())
	byHash := mustE(types.ComputeLookupHashData{Hash: h.ContentHash}.ToEntity())
	eval := func(prog entity.Entity, supply bool, more ...entity.Entity) (interface{}, error) {
		inc := append([]entity.Entity{prog, byHash}, more...)
		if supply {
			inc = append(inc, h)
		}
		return Evaluate(prog, NewScope(), DefaultBudget(), r.explicitCtx(r.installToken(), inc, new([]string)))
	}
	isH := func(v interface{}) bool { s, ok := v.(string); return ok && s == "cx15-cx16 H" }

	// CX-15: let a = lookup/hash(H) in lookup/tree(P), P holding lookup/hash(H).
	p := "/" + r.peer + "/app/cx15-supplied"
	r.bind(p, byHash)
	tree := mustE(types.ComputeLookupTreeData{Path: p}.ToEntity())
	prog := mustE(types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "a", Value: byHash.ContentHash}}, Body: tree.ContentHash}.ToEntity())
	v, err := eval(prog, true, tree)
	if isH(v) {
		t.Fatal("CX-15: tree-read code was served the H the authorized frame resolved by supply")
	}
	if code := errCode(t, v, err); code != ErrNotFound {
		t.Fatalf("CX-15: got %v / %v; want %s", v, err, ErrNotFound)
	}
	aLook := mustE(types.ComputeLookupScopeData{Name: "a"}.ToEntity())
	own := mustE(types.ComputeLetData{Bindings: []types.ComputeLetBinding{{Name: "a", Value: byHash.ContentHash}}, Body: aLook.ContentHash}.ToEntity())
	if v, err := eval(own, true, aLook); !isH(v) || err != nil {
		t.Fatalf("CX-15 control: the caller's own lookup/hash(H), H supplied, gave %v / %v; want H's value", v, err)
	}
	if v, err := eval(own, false, aLook); errCode(t, v, err) != ErrNotFound {
		t.Fatalf("CX-15 control: H not supplied gave %v / %v; want %s (H is admitted by supply alone)", v, err, ErrNotFound)
	}

	// CX-16: A supplies H; B's byte-identical evaluation does not.
	if v, err := eval(byHash, true); !isH(v) || err != nil {
		t.Fatalf("CX-16: A supplying H gave %v / %v; want H's value", v, err)
	}
	v, err = eval(byHash, false)
	if isH(v) {
		t.Fatal("CX-16: B, which did not supply H, was served the H A resolved")
	}
	if code := errCode(t, v, err); code != ErrNotFound {
		t.Fatalf("CX-16: B got %v / %v; want %s", v, err, ErrNotFound)
	}
	if v, err := eval(byHash, true); !isH(v) || err != nil {
		t.Fatalf("CX-16 control: B supplying H gave %v / %v; want H's value", v, err)
	}
}
