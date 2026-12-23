package compute

import (
	"testing"

	"github.com/fxamacker/cbor/v2"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Companion DRAFT 3 §2 (C-P-1…C-P-4) and core -P DRAFT 4 P-7, P-10: an
// evaluation's authorizing entry is the first passing entry that admits what
// it asks; it is bounded at the ask; a limit above the peer's default reads
// as the default (§1a); content-store access is asked only by naming it, and
// refuses. Mutations: authorize by the first passing entry → C-P-1 red;
// bound at the entry's value instead of the ask → P-7 red; read a present
// limit above the default as itself → C-P-4 and P-10 red; infer the
// content-store ask, or let the entry grant Tier 0 unasked → C-P-2 red.

func evalEntry(t *testing.T, ops, depth int, contentStore bool) types.GrantEntry {
	t.Helper()
	g := types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/compute"}},
		Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
		Operations: types.CapabilityScope{Include: []string{"eval"}},
	}
	lim := map[string]interface{}{}
	if ops > 0 {
		lim["max_compute_operations"] = uint64(ops)
	}
	if depth > 0 {
		lim["max_compute_depth"] = uint64(depth)
	}
	if len(lim) > 0 {
		raw, err := ecf.Encode(map[string]interface{}{"system/compute": lim})
		if err != nil {
			t.Fatal(err)
		}
		g.Constraints = cbor.RawMessage(raw)
	}
	if contentStore {
		raw, _ := ecf.Encode(map[string]interface{}{"content_store_access": true})
		g.Allowances = cbor.RawMessage(raw)
	}
	return g
}

func passingCtx(passing ...types.GrantEntry) *handler.HandlerContext {
	h := &handler.HandlerContext{PassingGrants: passing}
	if len(passing) > 0 {
		h.MatchingGrant = &passing[0]
	}
	return h
}

func knobs(t *testing.T, m map[string]interface{}) entity.Entity {
	t.Helper()
	if m == nil {
		return entity.Entity{}
	}
	return paramsWith(t, m)
}

func TestCP1_ALowerLimitDoesNotHideAnEntryThatAdmitsTheDefault(t *testing.T) {
	b, _, _ := authorizeEval(passingCtx(evalEntry(t, 10, 0, false), evalEntry(t, 0, 0, false)), entity.Entity{})
	if b.Operations != DefaultMaxOps {
		t.Errorf("C-P-1: operations %d, want the default %d (the second entry admits it)", b.Operations, DefaultMaxOps)
	}
	b, _, _ = authorizeEval(passingCtx(evalEntry(t, 10, 0, false)), entity.Entity{})
	if b.Operations != 10 {
		t.Errorf("C-P-1 control: operations %d, want 10", b.Operations)
	}
}

// C-P-2: an eval naming content_store_access reaches the entry that carries
// it, in either order; one not naming it gets no Tier 0 in either order;
// named under no entry carrying it, 403.
func TestCP2_ContentStoreAccessIsAskedByNamingItAndRefuses(t *testing.T) {
	plain, cs := evalEntry(t, 0, 0, false), evalEntry(t, 0, 0, true)
	named := knobs(t, map[string]interface{}{"content_store_access": true})
	for name, p := range map[string][]types.GrantEntry{"plain first": {plain, cs}, "reversed": {cs, plain}} {
		if _, tier0, refused := authorizeEval(passingCtx(p...), named); refused != nil || !tier0 {
			t.Errorf("C-P-2 (%s): an eval naming content_store_access did not run with Tier 0 (refused=%v)", name, refused != nil)
		}
		if _, tier0, refused := authorizeEval(passingCtx(p...), entity.Entity{}); refused != nil || tier0 {
			t.Errorf("C-P-2 (%s): an eval not naming it ran with Tier 0 (%v) or was refused (%v)", name, tier0, refused != nil)
		}
	}
	if _, _, refused := authorizeEval(passingCtx(plain), named); refused == nil || refused.Status != 403 {
		t.Error("C-P-2 control: naming content_store_access under no entry carrying it must be refused 403")
	}
}

// C-P-3 / P-7: an evaluation is bounded at the depth it asks, not at the
// larger value an entry allows, in either order.
func TestCP3_AnEvaluationIsBoundedAtTheDepthItAsks(t *testing.T) {
	shallow := evalEntry(t, 0, 100, false)
	plain := evalEntry(t, 0, 0, false)
	ask := knobs(t, map[string]interface{}{"max_depth": uint64(500)})
	for name, p := range map[string][]types.GrantEntry{"shallow first": {shallow, plain}, "reversed": {plain, shallow}} {
		if b, _, _ := authorizeEval(passingCtx(p...), ask); b.Depth != 500 {
			t.Errorf("C-P-3 / P-7 (%s): depth %d, want 500 (the ask)", name, b.Depth)
		}
	}
	if b, _, _ := authorizeEval(passingCtx(shallow), ask); b.Depth != 100 {
		t.Errorf("C-P-3 control: depth %d, want 100 (no entry admits 500)", b.Depth)
	}
}

// C-P-4 / P-10 (core -P DRAFT 4 §1a, B-566): a limit above the peer's
// default reads as the default, so a delegate that adds one runs no longer
// than its holder.
func TestCP4_ALimitAboveTheDefaultReadsAsTheDefault(t *testing.T) {
	bounds := uint64(500000)
	ctx := func(p ...types.GrantEntry) *handler.HandlerContext {
		h := passingCtx(p...)
		h.Bounds = &types.BoundsData{Budget: &bounds}
		return h
	}
	holder := evalEntry(t, 0, 0, false)
	delegate := evalEntry(t, 1000000000, 4096, false)
	params := knobs(t, map[string]interface{}{"budget": uint64(500000), "max_depth": uint64(2000)})
	for name, g := range map[string]types.GrantEntry{"holder": holder, "delegate": delegate} {
		b, _, _ := authorizeEval(ctx(g), params)
		if b.Operations != DefaultMaxOps || b.Depth != DefaultMaxDepth {
			t.Errorf("C-P-4 / P-10 (%s): budget %d ops, depth %d; want the defaults %d, %d", name, b.Operations, b.Depth, DefaultMaxOps, DefaultMaxDepth)
		}
	}
	if b := reactiveBudget(&delegate); b.Operations != DefaultMaxOps || b.Depth != DefaultMaxDepth {
		t.Errorf("C-P-4 (§7.4 reactive_budget): %d ops, depth %d; want the defaults", b.Operations, b.Depth)
	}
}

// C-P-6 (companion Am. 2; rust A-P-1): an ask above the peer's default is read at the
// default, as every entry's limit is (§1a), so the entry that grants all the
// peer can give is reached in either order. Mutation: drop askOf's clamp →
// no entry admits 500,000, the first passing entry applies, and the
// ten-step entry first answers 10; red.
func TestCP6_AnAskAboveTheDefaultReachesTheEntryThatGrantsTheDefault(t *testing.T) {
	bounds := uint64(500000)
	ctx := func(p ...types.GrantEntry) *handler.HandlerContext {
		h := passingCtx(p...)
		h.Bounds = &types.BoundsData{Budget: &bounds}
		return h
	}
	small, plain := evalEntry(t, 10, 0, false), evalEntry(t, 0, 0, false)
	deep := knobs(t, map[string]interface{}{"max_depth": uint64(DefaultMaxDepth * 4)})
	for name, p := range map[string][]types.GrantEntry{"small first": {small, plain}, "reversed": {plain, small}} {
		if b, _, refused := authorizeEval(ctx(p...), entity.Entity{}); refused != nil || b.Operations != DefaultMaxOps {
			t.Errorf("C-P-6 (%s): budget %d ops, want the default %d", name, b.Operations, DefaultMaxOps)
		}
	}
	shallow := evalEntry(t, 0, 8, false)
	for name, p := range map[string][]types.GrantEntry{"shallow first": {shallow, plain}, "reversed": {plain, shallow}} {
		if b, _, refused := authorizeEval(passingCtx(p...), deep); refused != nil || b.Depth != DefaultMaxDepth {
			t.Errorf("C-P-6 depth (%s): depth %d, want the default %d", name, b.Depth, DefaultMaxDepth)
		}
	}
	if b, _, _ := authorizeEval(ctx(small), entity.Entity{}); b.Operations != 10 {
		t.Errorf("C-P-6 control: budget %d ops, want 10 (the only entry)", b.Operations)
	}
}
