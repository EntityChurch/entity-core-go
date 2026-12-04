package compute

import (
	"fmt"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestHoleA67_ComputeClosureScopeReadsAnyHeldEntity — EXTENSION-COMPUTE §2.3
// closure `env` / compute/scope `kind: entity` bindings (not in A-67 DRAFT 2's
// list; core -L L1 "follows a reference from an entity the request supplied",
// L3).
//
// The hole: LoadScope resolves a scope binding's entity_hash straight from
// the content store (by its own comment, not through
// validate_compute_resolvable), so a caller who supplies a closure whose env
// binds "s" to H(X), and a body `lookup/scope("s")`, evaluates to X: bytes
// the caller never supplied and could not read at any path. The same X named
// directly by lookup/hash is refused, so the scope road is the bypass.
//
// What the fix must make true: a scope binding's entity is admitted as any
// other reference is (supplied, or readable from the evaluation's anchor);
// otherwise the evaluation answers as it does for an entity hash not held.
func TestHoleA67_ComputeClosureScopeReadsAnyHeldEntity(t *testing.T) {
	const marker = "held for someone else, never supplied"
	eval := func(target hash.Hash) (string, error) {
		ctx, cs := testCtx()
		raw, _ := ecf.Encode(map[string]string{"c": marker})
		x, _ := entity.NewEntity("test/doc", cbor.RawMessage(raw))
		mustPut(t, cs, x)

		// In a peer, hctx.Store is the request overlay: what the request
		// carries in included reads through the content store (R-1).
		supply := func(e entity.Entity) hash.Hash { ctx.Included[e.ContentHash] = e; cs.Put(e); return e.ContentHash }
		th := target
		if th.IsZero() {
			th = x.ContentHash
		}
		scope := mustE(types.ComputeScopeData{Bindings: map[string]types.ComputeScopeBinding{
			"s": {Kind: types.ScopeBindingKindEntity, EntityHash: &th},
		}}.ToEntity())
		sH := supply(scope)
		body := supply(mustE(types.ComputeLookupScopeData{Name: "s"}.ToEntity()))
		closure := supply(mustE(types.ComputeClosureData{Params: []string{}, Body: body, Env: &sH}.ToEntity()))
		apply := mustE(types.ComputeApplyData{Fn: closure, Args: map[string]hash.Hash{}}.ToEntity())
		supply(apply)
		res, err := Evaluate(apply, NewScope(), DefaultBudget(), ctx)
		return fmt.Sprintf("%v", res), err
	}

	raw, _ := ecf.Encode(map[string]string{"c": marker})
	x, _ := entity.NewEntity("test/doc", cbor.RawMessage(raw))
	held, herr := eval(hash.Hash{})
	if strings.Contains(held, x.ContentHash.String()) {
		t.Errorf("a closure whose scope names H(X) evaluated to X's bytes: %s", held)
	}
	absentEnt, _ := entity.NewEntity("test/doc", cbor.RawMessage{0xa0})
	notHeld, nerr := eval(absentEnt.ContentHash)
	norm := func(s string, err error) string {
		return fmt.Sprintf("%v|%s", err != nil, s)
	}
	if (herr == nil) != (nerr == nil) {
		t.Errorf("held answers %q, not held answers %q: they must be the same kind of answer", norm(held, herr), norm(notHeld, nerr))
	}
}
