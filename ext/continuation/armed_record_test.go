package continuation

import (
	"context"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestAContinuationInstallDidNotWriteAdvancesNothing is the never-armed row
// at CONTINUATION (binding-admits Am. 1 §4; Am. 7 §20.1): only a record install
// wrote arms its dispatch_capability. A forward continuation and a join bound
// by tree put, each naming a capability this peer really retains for another
// installed continuation and a target of the planter's choosing, dispatch
// nothing. So does an installed record rebound with its target changed.
// Control: the installed continuation advances.
//
// Red before: the advance read any continuation at the path and dispatched
// under its dispatch_capability as both the stored and the caller capability.
// Mutation: make armedRecord answer true → the planted records dispatch.
func TestAContinuationInstallDidNotWriteAdvancesNothing(t *testing.T) {
	h := NewHandler()
	hctx := newTestContext()
	var dispatched []string
	hctx.Execute = func(ctx context.Context, uri, op string, params entity.Entity, opts ...handler.ExecuteOption) (*handler.Response, error) {
		dispatched = append(dispatched, uri)
		raw, _ := ecf.Encode(map[string]any{"ok": true})
		res, _ := entity.NewEntity("primitive/any", cbor.RawMessage(raw))
		return &handler.Response{Status: 200, Result: res}, nil
	}
	capHash := testCapHash(t, hctx.Store)
	standing := uint64(0)
	storeContinuation(t, hctx, "system/inbox/installed", types.ContinuationData{
		Target: "app/victim", Operation: "put", RemainingExecutions: &standing, DispatchCapability: capHash,
	})
	advance := func(path string) uint {
		t.Helper()
		resp, err := h.Handle(context.Background(), makeAdvanceRequest(t, hctx, path, 200, map[string]any{"v": 1}))
		if err != nil {
			t.Fatal(err)
		}
		return resp.Status
	}
	plant := func(path string, ent entity.Entity) {
		t.Helper()
		hv, err := hctx.Store.Put(ent)
		if err != nil {
			t.Fatal(err)
		}
		hctx.LocationIndex.Set(path, hv)
	}

	if advance("system/inbox/installed"); len(dispatched) != 1 || dispatched[0] != "app/victim" {
		t.Fatalf("control: the installed continuation dispatched %v, want [app/victim]", dispatched)
	}

	fwd, _ := types.ContinuationData{Target: "app/planted", Operation: "put", RemainingExecutions: &standing, DispatchCapability: capHash}.ToEntity()
	plant("system/inbox/planted", fwd)
	plant("system/inbox/installed", fwd) // the installed path rebound with another target
	join, _ := types.ContinuationJoinData{Expected: []string{"a"}, Target: "app/planted", Operation: "put", DispatchCapability: capHash}.ToEntity()
	plant("system/inbox/join", join)

	dispatched = nil
	advance("system/inbox/planted")
	advance("system/inbox/installed")
	advance("system/inbox/join/a")
	if len(dispatched) != 0 {
		t.Fatalf("records install did not write dispatched %v under a retained capability", dispatched)
	}
}

// TestW9IsJudgedBeforeArming: a continuation naming no dispatch_capability is
// refused 400 invalid_continuation (W9, §3.5) whoever wrote it, never answered
// as no continuation. install stores no such record, so the arming check
// alone would answer it {advanced: false} and hide W9's refusal (gate row
// continuations.w9_rejected, red at b1010f 665dca42).
func TestW9IsJudgedBeforeArming(t *testing.T) {
	h := NewHandler()
	hctx := newTestContext()
	ent, err := types.ContinuationData{Target: "app/x", Operation: "put"}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	hv, err := hctx.Store.Put(ent)
	if err != nil {
		t.Fatal(err)
	}
	hctx.LocationIndex.Set("system/inbox/w9", hv)
	resp, err := h.Handle(context.Background(), makeAdvanceRequest(t, hctx, "system/inbox/w9", 200, map[string]any{"v": 1}))
	if err != nil {
		t.Fatal(err)
	}
	ed, _ := types.ErrorDataFromEntity(resp.Result)
	if resp.Status != 400 || ed.Code != "invalid_continuation" {
		t.Fatalf("a continuation with no dispatch_capability answered %d %q, want 400 invalid_continuation", resp.Status, ed.Code)
	}
}

// TestARMReplay1_ARecordTheHandlerReplacedOrConsumedArmsNothing is ARM-REPLAY-1
// at CONTINUATION (binding-admission §24.1: a proof ends with its record). A
// forward continuation of two executions advances once and is rebound with
// one left; the original bytes, put back, advance nothing, so the count is
// not reset. A one-shot consumed by its execution, put back, advances
// nothing. A join whose round received a slot, its earlier record put back,
// advances nothing. Controls: the same records, untouched, advance their
// counted executions.
//
// Red before: the generation is named without remaining_executions or the
// round (handler.ContinuationAuthority), so it survived the rebind and the
// old bytes armed — a two-execution continuation dispatched three times.
// Mutation: make armedRecord skip handler.RecordWritten → red.
func TestARMReplay1_ARecordTheHandlerReplacedOrConsumedArmsNothing(t *testing.T) {
	type rig struct {
		h          *Handler
		hctx       *handler.HandlerContext
		dispatched int
	}
	newRig := func() *rig {
		r := &rig{h: NewHandler(), hctx: newTestContext()}
		r.hctx.Execute = func(ctx context.Context, uri, op string, params entity.Entity, opts ...handler.ExecuteOption) (*handler.Response, error) {
			r.dispatched++
			raw, _ := ecf.Encode(map[string]any{"ok": true})
			res, _ := entity.NewEntity("primitive/any", cbor.RawMessage(raw))
			return &handler.Response{Status: 200, Result: res}, nil
		}
		return r
	}
	advance := func(r *rig, path string) {
		t.Helper()
		if _, err := r.h.Handle(context.Background(), makeAdvanceRequest(t, r.hctx, path, 200, map[string]any{"v": 1})); err != nil {
			t.Fatal(err)
		}
	}
	putBack := func(r *rig, path string, ent entity.Entity) {
		t.Helper()
		hv, err := r.hctx.Store.Put(ent)
		if err != nil {
			t.Fatal(err)
		}
		r.hctx.LocationIndex.Set(path, hv)
	}
	forward := func(r *rig, n uint64) entity.Entity {
		c := types.ContinuationData{Target: "app/victim", Operation: "put", RemainingExecutions: &n, DispatchCapability: testCapHash(t, r.hctx.Store)}
		storeContinuation(t, r.hctx, "system/inbox/c", c)
		ent, _ := c.ToEntity()
		return ent
	}

	t.Run("replaced by a decrement", func(t *testing.T) {
		r := newRig()
		old := forward(r, 2)
		advance(r, "system/inbox/c")
		putBack(r, "system/inbox/c", old)
		advance(r, "system/inbox/c")
		advance(r, "system/inbox/c")
		if r.dispatched != 1 {
			t.Fatalf("a two-execution continuation, its first record put back after one advance, dispatched %d times; want 1: the bytes the decrement replaced arm nothing", r.dispatched)
		}
	})
	t.Run("control: untouched, two executions", func(t *testing.T) {
		r := newRig()
		forward(r, 2)
		advance(r, "system/inbox/c")
		advance(r, "system/inbox/c")
		advance(r, "system/inbox/c")
		if r.dispatched != 2 {
			t.Fatalf("a two-execution continuation dispatched %d times; want 2", r.dispatched)
		}
	})
	t.Run("consumed", func(t *testing.T) {
		r := newRig()
		old := forward(r, 1)
		advance(r, "system/inbox/c")
		if _, ok := r.hctx.LocationIndex.Get("system/inbox/c"); ok {
			t.Fatal("rig: the one-shot is still bound after its execution")
		}
		putBack(r, "system/inbox/c", old)
		advance(r, "system/inbox/c")
		if r.dispatched != 1 {
			t.Fatalf("a consumed one-shot, put back, dispatched again (%d in all); want 1", r.dispatched)
		}
	})
	t.Run("a join's earlier round", func(t *testing.T) {
		for _, replay := range []bool{true, false} {
			r := newRig()
			j := types.ContinuationJoinData{Expected: []string{"a", "b"}, Target: "app/victim", Operation: "put", DispatchCapability: testCapHash(t, r.hctx.Store)}
			storeJoin(t, r.hctx, "system/inbox/j", j)
			advance(r, "system/inbox/j/a")
			// The record the handler wrote after slot a: a round half done.
			mid, ok := r.hctx.LocationIndex.Get("system/inbox/j")
			if !ok {
				t.Fatal("rig: no join bound after slot a")
			}
			midEnt, _ := r.hctx.Store.Get(mid)
			advance(r, "system/inbox/j/b") // completes, and the round resets
			if r.dispatched != 1 {
				t.Fatalf("rig: the round completed with %d dispatched; want 1", r.dispatched)
			}
			if replay {
				putBack(r, "system/inbox/j", midEnt)
			}
			advance(r, "system/inbox/j/b")
			switch {
			case replay && r.dispatched != 1:
				t.Fatalf("the join's half-done round, put back after the round completed, completed again on slot b (%d dispatched in all); want 1: the round the reset replaced arms nothing", r.dispatched)
			case !replay && r.dispatched != 1:
				t.Fatalf("control: slot b alone in a fresh round dispatched (%d in all); want 1", r.dispatched)
			}
		}
	})
}

// TestACountedJoinFiresItsCountAndNoMore: a join installed with
// remaining_executions 2 fires on two complete rounds and is then gone; a
// third round fires nothing. Until 2026-12-12 the round reset rebound the
// join with the count the round started with, so a counted join of two or
// more never counted down. Mutation: reset with the round's own join → red.
func TestACountedJoinFiresItsCountAndNoMore(t *testing.T) {
	h := NewHandler()
	hctx := newTestContext()
	fired := 0
	hctx.Execute = func(ctx context.Context, uri, op string, params entity.Entity, opts ...handler.ExecuteOption) (*handler.Response, error) {
		fired++
		raw, _ := ecf.Encode(map[string]any{"ok": true})
		res, _ := entity.NewEntity("primitive/any", cbor.RawMessage(raw))
		return &handler.Response{Status: 200, Result: res}, nil
	}
	two := uint64(2)
	storeJoin(t, hctx, "system/inbox/j", types.ContinuationJoinData{
		Expected: []string{"a", "b"}, Target: "app/x", Operation: "put", RemainingExecutions: &two, DispatchCapability: testCapHash(t, hctx.Store),
	})
	for round := 0; round < 3; round++ {
		for _, slot := range []string{"a", "b"} {
			if _, err := h.Handle(context.Background(), makeAdvanceRequest(t, hctx, "system/inbox/j/"+slot, 200, map[string]any{"v": round})); err != nil {
				t.Fatal(err)
			}
		}
	}
	if fired != 2 {
		t.Fatalf("a join of two executions fired %d times over three complete rounds; want 2", fired)
	}
	if _, ok := hctx.LocationIndex.Get("system/inbox/j"); ok {
		t.Fatal("the join is still bound after its last execution")
	}
}
