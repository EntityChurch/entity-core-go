package compute

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Rows CX-15 and CX-16 of the road-and-memo draft (DRAFT 1 §6, R2): a memo
// entry is reused only within the evaluation that made it, in a frame of the
// same kind. go's evaluator keeps no memo table, so R2 moves nothing here;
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
