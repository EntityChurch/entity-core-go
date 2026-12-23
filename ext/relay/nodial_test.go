package relay

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"
)

// ctxResolver records, per lookup, whether it was handed a ctx and whether
// that ctx carried go's dial-only option.
type ctxResolver struct{ calls []string }

func (r *ctxResolver) Resolve(string) (types.InboxRelayData, bool) {
	r.calls = append(r.calls, "no ctx")
	return types.InboxRelayData{}, false
}

func (r *ctxResolver) ResolveContext(ctx context.Context, _ string) (types.InboxRelayData, bool) {
	if handler.OpenConnectionOnlyFrom(ctx) {
		r.calls = append(r.calls, "dial-only")
	} else {
		r.calls = append(r.calls, "unmarked")
	}
	return types.InboxRelayData{}, false
}

// TestDialOnly_EveryDeclarationLookupCarriesTheForwardsCtx: a terminal-hop
// forward whose destination is unreachable looks the destination's inbox-relay
// declaration up twice (the carried delivery, then the §6.2.1 fallback target).
// Both lookups reach a ctx-taking resolver with the forward's ctx, so a
// dial-only forward's lookups are dial-only too (go's SDK feature;
// core/handler's package doc).
// Mutation: either lookup calls Resolve instead of ResolveInboxRelay → "no
// ctx", red.
func TestDialOnly_EveryDeclarationLookupCarriesTheForwardsCtx(t *testing.T) {
	h := newTestHandler(t)
	h.SetDispatcher(&fakeDispatcher{deliverErr: ErrDestinationUnreachable})
	r := &ctxResolver{}
	h.SetInboxRelayResolver(r)

	hctx := newTestContext()
	inner := makeInnerEnvelope(t, "dial-only")
	hctx.Included[inner.ContentHash] = inner
	params, _ := types.ForwardRequestData{
		Destination: tFakeDest, NextHop: tFakeDest, TTLHops: 3, EnvelopeInner: inner.ContentHash,
	}.ToEntity()
	if _, err := h.Handle(handler.ContextOpenConnectionOnly(context.Background()), &handler.Request{
		Operation: OpForward, Params: params, Context: hctx,
	}); err != nil {
		t.Fatal(err)
	}
	if len(r.calls) != 2 {
		t.Fatalf("lookups: %v, want two (the terminal delivery and the fallback target)", r.calls)
	}
	for i, c := range r.calls {
		if c != "dial-only" {
			t.Fatalf("lookup %d was %q, want dial-only: %v", i, c, r.calls)
		}
	}
}
