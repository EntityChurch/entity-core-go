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
