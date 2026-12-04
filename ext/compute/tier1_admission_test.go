package compute

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// A-67 Amendment 3 §15.4 (arch ROUTING-2026-11-22-a, A-LC-1): COMPUTE Tier 1
// admitted any held entity of a compute type to any caller naming its hash.
// compute/literal carries arbitrary data and compute/result another
// principal's result, so Tier 1 was a by-hash read of every compute-typed
// entity the peer holds. A compute-typed entity now resolves only when it was
// supplied in `included`, created by this evaluation (N4), sealed into the
// installed subgraph (Tier 2), or bound at a path the principal may `get`.
// Otherwise it is unresolved: the same answer as not held.

const t1Peer = "2Peer1AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

// t1Ctx is a caller whose capability reads /{peer}/app/* only.
func t1Ctx(t *testing.T) (*EvalContext, store.ContentStore, store.LocationIndex) {
	t.Helper()
	cs := store.NewMemoryContentStore()
	li := store.NewMemoryLocationIndex()
	cap := makeCapEntity(t, []string{"get"}, []string{"system/tree"}, []string{"/" + t1Peer + "/app/*"})
	return &EvalContext{
		ContentStore:  cs,
		LocationIndex: li,
		LocalPeerID:   t1Peer,
		Capability:    cap,
		Included:      make(map[hash.Hash]entity.Entity),
	}, cs, li
}

// anotherPrincipalsResult is a compute/result held here and bound at a path
// the caller may not read.
func anotherPrincipalsResult(t *testing.T, cs store.ContentStore, li store.LocationIndex) entity.Entity {
	t.Helper()
	r := mustE(types.ComputeResultData{Value: "someone else's answer"}.ToEntity())
	if err := li.Set("/"+t1Peer+"/private/result", mustPut(t, cs, r)); err != nil {
		t.Fatal(err)
	}
	return r
}

func lookupHash(h hash.Hash) entity.Entity {
	return mustE(types.ComputeLookupHashData{Hash: h}.ToEntity())
}

// notHeldAnswer is what the same expression answers for a hash nobody holds.
func notHeldAnswer(t *testing.T, ctx *EvalContext) *ComputeError {
	t.Helper()
	unheld := mustE(types.ComputeLiteralData{Value: "never stored"}.ToEntity())
	_, err := Evaluate(lookupHash(unheld.ContentHash), NewScope(), DefaultBudget(), ctx)
	ce, ok := err.(*ComputeError)
	if !ok {
		t.Fatalf("an unheld hash: got %v, want a ComputeError", err)
	}
	return ce
}

func requireNotHeld(t *testing.T, ctx *EvalContext, expr entity.Entity, what string) {
	t.Helper()
	want := notHeldAnswer(t, ctx)
	res, err := Evaluate(expr, NewScope(), DefaultBudget(), ctx)
	if err == nil {
		t.Fatalf("%s resolved (%v): Tier 1 is a by-hash read of a held compute-typed entity", what, res)
	}
	ce, ok := err.(*ComputeError)
	if !ok || ce.Code != want.Code {
		t.Fatalf("%s: got %v, want the not-held answer %q", what, err, want.Code)
	}
}

func TestTier1_AnotherPrincipalsHeldResultIsNotResolvedByHash(t *testing.T) {
	ctx, cs, li := t1Ctx(t)
	r := anotherPrincipalsResult(t, cs, li)
	requireNotHeld(t, ctx, lookupHash(r.ContentHash), "another principal's compute/result, named by hash")
}

func TestTier1_AHeldLiteralBoundNowhereIsNotResolvedByHash(t *testing.T) {
	ctx, cs, _ := t1Ctx(t)
	lit := mustE(types.ComputeLiteralData{Value: "a secret carried as a literal"}.ToEntity())
	mustPut(t, cs, lit)
	requireNotHeld(t, ctx, lookupHash(lit.ContentHash), "a held compute/literal bound nowhere")

	// As an operand, too: the reference is the caller's, whatever node names it.
	one := mustE(types.ComputeLiteralData{Value: int64(1)}.ToEntity())
	ctx.Included[one.ContentHash] = one
	add := mustE(types.ComputeArithmeticData{Op: "add", Left: one.ContentHash, Right: lit.ContentHash}.ToEntity())
	requireNotHeld(t, ctx, add, "a held compute/literal as an arithmetic operand")
}

// --- the admitting roads, one control each ---

func TestTier1_ASuppliedEntityResolves(t *testing.T) {
	ctx, cs, li := t1Ctx(t)
	r := anotherPrincipalsResult(t, cs, li)
	ctx.Included[r.ContentHash] = r
	res, err := Evaluate(lookupHash(r.ContentHash), NewScope(), DefaultBudget(), ctx)
	if err != nil {
		t.Fatalf("a supplied compute/result must resolve: %v", err)
	}
	if got, ok := res.(entity.Entity); !ok || got.ContentHash != r.ContentHash {
		t.Fatalf("got %v, want the supplied entity", res)
	}
}

func TestTier1_AnIncludedEntryUnderAnotherHashIsNotSupplied(t *testing.T) {
	ctx, cs, li := t1Ctx(t)
	r := anotherPrincipalsResult(t, cs, li)
	decoy := mustE(types.ComputeLiteralData{Value: "decoy"}.ToEntity())
	ctx.Included[r.ContentHash] = decoy // keyed by a hash it does not have
	requireNotHeld(t, ctx, lookupHash(r.ContentHash), "an included entry keyed by another entity's hash")
}

func TestTier1_AnEntityBoundAtAReadablePathResolves(t *testing.T) {
	ctx, cs, li := t1Ctx(t)
	lit := mustE(types.ComputeLiteralData{Value: int64(7)}.ToEntity())
	if err := li.Set("/"+t1Peer+"/app/seven", mustPut(t, cs, lit)); err != nil {
		t.Fatal(err)
	}
	res, err := Evaluate(lookupHash(lit.ContentHash), NewScope(), DefaultBudget(), ctx)
	if err != nil {
		t.Fatalf("a compute/literal bound at a path the principal may get must resolve: %v", err)
	}
	if toIntValue(res) != 7 {
		t.Fatalf("got %v, want 7", res)
	}
}

func TestTier1_ReadableAtOnePathOfSeveralIsReadable(t *testing.T) {
	ctx, cs, li := t1Ctx(t)
	r := anotherPrincipalsResult(t, cs, li) // bound at /private/result (unreadable)
	if err := li.Set("/"+t1Peer+"/app/shared", r.ContentHash); err != nil {
		t.Fatal(err)
	}
	if _, err := Evaluate(lookupHash(r.ContentHash), NewScope(), DefaultBudget(), ctx); err != nil {
		t.Fatalf("an entity also bound at a readable path must resolve: %v", err)
	}
}

func TestTier1_ASealedEntityResolves(t *testing.T) {
	ctx, cs, li := t1Ctx(t)
	r := anotherPrincipalsResult(t, cs, li)
	ctx.AuthorizedDataHashes = map[hash.Hash]bool{r.ContentHash: true}
	if _, err := Evaluate(lookupHash(r.ContentHash), NewScope(), DefaultBudget(), ctx); err != nil {
		t.Fatalf("an entity sealed into the installed subgraph must resolve (Tier 2): %v", err)
	}
}

func TestTier1_AnEntityThisEvaluationCreatedResolves(t *testing.T) {
	ctx, cs, _ := t1Ctx(t)
	// A construct this evaluation materializes is created by it (N4); reading
	// its hash back in the same evaluation resolves it.
	val := mustE(types.ComputeLiteralData{Value: int64(5)}.ToEntity())
	ctx.Included[val.ContentHash] = val
	made := mustE(types.ComputeLiteralData{Value: int64(9)}.ToEntity())
	// Simulate the evaluation's own write, the way materialize/CaptureScope do:
	// through the evaluation's content store, during the evaluation.
	ctx.beginEvaluation()
	if _, err := ctx.ContentStore.Put(made); err != nil {
		t.Fatal(err)
	}
	res, err := Evaluate(lookupHash(made.ContentHash), NewScope(), DefaultBudget(), ctx)
	if err != nil {
		t.Fatalf("an entity this evaluation created must resolve (N4): %v", err)
	}
	if toIntValue(res) != 9 {
		t.Fatalf("got %v, want 9", res)
	}
	// The same entity in a fresh evaluation was not created by it.
	fresh := &EvalContext{ContentStore: cs, LocationIndex: ctx.LocationIndex, LocalPeerID: t1Peer,
		Capability: ctx.Capability, Included: map[hash.Hash]entity.Entity{}}
	requireNotHeld(t, fresh, lookupHash(made.ContentHash), "an entity a previous evaluation created")
}

func TestTier1_ThePeersOwnActIsNotScoped(t *testing.T) {
	cs := store.NewMemoryContentStore()
	lit := mustE(types.ComputeLiteralData{Value: int64(3)}.ToEntity())
	mustPut(t, cs, lit)
	ctx := &EvalContext{ContentStore: cs, Included: map[hash.Hash]entity.Entity{}, PeerOwnAct: true}
	if _, err := Evaluate(lookupHash(lit.ContentHash), NewScope(), DefaultBudget(), ctx); err != nil {
		t.Fatalf("the peer's own act reads what it holds (core -C Am. 1): %v", err)
	}
	// And a context that serves no principal and is NOT marked the peer's own
	// act admits nothing by holding.
	unmarked := &EvalContext{ContentStore: cs, Included: map[hash.Hash]entity.Entity{}}
	requireNotHeld(t, unmarked, lookupHash(lit.ContentHash), "a held literal under an unmarked, principal-less context")
}
