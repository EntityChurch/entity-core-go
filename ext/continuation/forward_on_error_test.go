package continuation

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"
)

// The rows of A-FORWARD-STEP-S-OWN-FAILURE-REACHES-ITS-ON-ERROR-AND-A-MARKER-
// BINDS-ONLY-WHEN-NOTHING-HANDLES-IT §5, as unit rows (CONTINUATION 1.33).
// Row 4, the control with no on_error, is TestForwardDispatchHandlerNon2xxIsCompleted.

const (
	fwdTarget = "system/tree"
	fwdSink   = "system/inbox/fwd-errors"
)

// forwardRefused answers 403 at the forward target. At the on_error sink it
// records the delivery and answers sinkStatus.
func forwardRefused(t *testing.T, hctx *handler.HandlerContext, sinkStatus uint, deliveries *[]entity.Entity) {
	t.Helper()
	hctx.Execute = func(ctx context.Context, uri, op string, params entity.Entity, opts ...handler.ExecuteOption) (*handler.Response, error) {
		if uri == fwdSink {
			*deliveries = append(*deliveries, params)
			if sinkStatus >= 400 {
				ed, _ := types.ErrorData{Code: "sink_down"}.ToEntity()
				return &handler.Response{Status: sinkStatus, Result: ed}, nil
			}
			ok, _ := types.ErrorData{Code: "ok"}.ToEntity()
			return &handler.Response{Status: 200, Result: ok}, nil
		}
		ed, _ := types.ErrorData{Code: "capability_denied"}.ToEntity()
		return &handler.Response{Status: 403, Result: ed}, nil
	}
}

func lostPaths(hctx *handler.HandlerContext) []string {
	var out []string
	for _, e := range hctx.LocationIndex.List("system/runtime/chain-errors/lost/") {
		out = append(out, e.Path)
	}
	return out
}

// Row 1: a step with on_error whose forward target answers 403. on_error
// receives one system/inbox/delivery carrying status 403 and the target's
// result, no marker is bound, and remaining_executions is decremented.
func TestForwardNon2xxReachesOnError(t *testing.T) {
	h := NewHandler()
	hctx := newTestContext()
	hctx.RequestID = "req-1"
	var deliveries []entity.Entity
	forwardRefused(t, hctx, 200, &deliveries)
	remaining := uint64(1)
	storeContinuation(t, hctx, "system/inbox/fwd", types.ContinuationData{
		Target:              fwdTarget,
		Operation:           "put",
		OnError:             &types.DeliverySpec{URI: fwdSink, Operation: "receive"},
		RemainingExecutions: &remaining,
		DispatchCapability:  testCapHash(t, hctx.Store),
	})
	resp, err := h.Handle(context.Background(), makeAdvanceRequest(t, hctx, "system/inbox/fwd", 200, "payload"))
	if err != nil || resp.Status != 200 {
		t.Fatalf("advance: status %v, err %v; want 200 (v1.10: a completed dispatch)", resp, err)
	}
	if len(deliveries) != 1 {
		t.Fatalf("on_error received %d deliveries, want 1: a forward step's own failure reaches its on_error (v1.33)", len(deliveries))
	}
	d := deliveries[0]
	if d.Type != types.TypeInboxDelivery {
		t.Fatalf("on_error params type %q, want %q (§3.4)", d.Type, types.TypeInboxDelivery)
	}
	dd, err := types.InboxDeliveryDataFromEntity(d)
	if err != nil {
		t.Fatal(err)
	}
	if dd.Status != 403 || dd.OriginalRequestID != "req-1" {
		t.Fatalf("delivery = status %d, original_request_id %q; want 403, req-1", dd.Status, dd.OriginalRequestID)
	}
	var ed types.ErrorData
	if err := ecf.Decode(dd.Result, &ed); err != nil || ed.Code != "capability_denied" {
		t.Fatalf("delivery result does not carry the target's result: %v, %+v", err, ed)
	}
	if m := lostPaths(hctx); len(m) != 0 {
		t.Fatalf("a handled forward failure bound markers %v: it is observed once", m)
	}
	if hctx.LocationIndex.Has("system/inbox/fwd") {
		t.Fatal("remaining_executions not decremented (v1.10)")
	}
}

// Row 2: as row 1, with an on_error whose own dispatch fails: one A.1
// marker, and no capability_denied marker.
func TestForwardNon2xxOnErrorFailsBindsOneA1Marker(t *testing.T) {
	h := NewHandler()
	hctx := newTestContext()
	hctx.RequestID = "req-2"
	hctx.Bounds = &types.BoundsData{ChainID: "chain-2"}
	var deliveries []entity.Entity
	forwardRefused(t, hctx, 503, &deliveries)
	storeContinuation(t, hctx, "system/inbox/fwd", types.ContinuationData{
		Target:             fwdTarget,
		Operation:          "put",
		OnError:            &types.DeliverySpec{URI: fwdSink, Operation: "receive"},
		DispatchCapability: testCapHash(t, hctx.Store),
	})
	if _, err := h.Handle(context.Background(), makeAdvanceRequest(t, hctx, "system/inbox/fwd", 200, "payload")); err != nil {
		t.Fatal(err)
	}
	m := lostPaths(hctx)
	a1 := hctx.LocationIndex.List("system/runtime/chain-errors/lost/chain-2/req-2/on_error_dispatch_failed/")
	denied := hctx.LocationIndex.List("system/runtime/chain-errors/lost/chain-2/req-2/capability_denied/")
	if len(a1) != 1 || len(denied) != 0 || len(m) != 1 {
		t.Fatalf("markers %v: want exactly one on_error_dispatch_failed and no capability_denied", m)
	}
}

// Row 3: a retry loop whose on_error re-arms it, against a target that
// refuses N times: N on_error deliveries and zero markers.
func TestForwardNon2xxRetryLoopIsToldEveryTimeAndBindsNothing(t *testing.T) {
	h := NewHandler()
	hctx := newTestContext()
	var deliveries []entity.Entity
	forwardRefused(t, hctx, 200, &deliveries)
	storeContinuation(t, hctx, "system/inbox/loop", types.ContinuationData{
		Target:             fwdTarget,
		Operation:          "put",
		OnError:            &types.DeliverySpec{URI: fwdSink, Operation: "receive"},
		DispatchCapability: testCapHash(t, hctx.Store),
	})
	const n = 5
	for i := 0; i < n; i++ {
		if _, err := h.Handle(context.Background(), makeAdvanceRequest(t, hctx, "system/inbox/loop", 200, i)); err != nil {
			t.Fatal(err)
		}
	}
	if len(deliveries) != n {
		t.Fatalf("on_error received %d deliveries over %d refusals, want %d", len(deliveries), n, n)
	}
	if m := lostPaths(hctx); len(m) != 0 {
		t.Fatalf("a handled retry loop bound %d markers, want 0 (reading (b))", len(m))
	}
}

// Row 5's first control, and the delivery's shape on the inbound road: an
// inbound error with on_error is routed and not forwarded, as a
// system/inbox/delivery carrying the inbound status.
func TestInboundErrorRoutesToOnErrorAsADelivery(t *testing.T) {
	h := NewHandler()
	hctx := newTestContext()
	hctx.RequestID = "req-5"
	var deliveries []entity.Entity
	forwarded := false
	hctx.Execute = func(ctx context.Context, uri, op string, params entity.Entity, opts ...handler.ExecuteOption) (*handler.Response, error) {
		if uri == fwdSink {
			deliveries = append(deliveries, params)
		} else {
			forwarded = true
		}
		ok, _ := types.ErrorData{Code: "ok"}.ToEntity()
		return &handler.Response{Status: 200, Result: ok}, nil
	}
	storeContinuation(t, hctx, "system/inbox/in", types.ContinuationData{
		Target:             fwdTarget,
		Operation:          "put",
		OnError:            &types.DeliverySpec{URI: fwdSink, Operation: "receive"},
		DispatchCapability: testCapHash(t, hctx.Store),
	})
	if _, err := h.Handle(context.Background(), makeAdvanceRequest(t, hctx, "system/inbox/in", 502, map[string]interface{}{"code": "upstream"})); err != nil {
		t.Fatal(err)
	}
	if forwarded {
		t.Fatal("an inbound error with on_error was forwarded")
	}
	if len(deliveries) != 1 || deliveries[0].Type != types.TypeInboxDelivery {
		t.Fatalf("on_error deliveries %v, want one %s", deliveries, types.TypeInboxDelivery)
	}
	dd, _ := types.InboxDeliveryDataFromEntity(deliveries[0])
	if dd.Status != 502 || dd.OriginalRequestID != "req-5" {
		t.Fatalf("delivery = status %d, original_request_id %q; want 502, req-5", dd.Status, dd.OriginalRequestID)
	}
}
