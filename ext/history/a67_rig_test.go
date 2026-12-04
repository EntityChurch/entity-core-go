package history

import (
	"context"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

func rollbackRig(t *testing.T) (*Handler, store.ContentStore, *store.NamespacedIndex, string, hash.Hash) {
	t.Helper()
	h, recorder, cs, nli, nsli := setupHandlerTest(t)
	putConfig(t, nli, cs, "all", types.HistoryConfigData{Pattern: "*", Enabled: true})
	recorder.Load()
	path := "/" + testPeerID + "/docs/report"
	e1 := makeTestEntity(t, "test/doc", "original")
	h1, _ := cs.Put(e1)
	nli.Set(path, h1)
	e2 := makeTestEntity(t, "test/doc", "modified")
	h2, _ := cs.Put(e2)
	nli.Set(path, h2)
	return h, cs, nsli, path, h1
}

func rollback(t *testing.T, h *Handler, cs store.ContentStore, li store.LocationIndex, capEnt entity.Entity, path string, target hash.Hash) (uint, string) {
	t.Helper()
	p, _ := types.HistoryRollbackParamsData{Path: path, TargetHash: target}.ToEntity()
	hctx := makeHandlerContext(cs, li)
	hctx.CallerCapability = capEnt
	resp, err := h.Handle(context.Background(), &handler.Request{Operation: "rollback", Params: p, Context: hctx})
	if err != nil {
		t.Fatal(err)
	}
	var e types.ErrorData
	if resp.Status != 200 {
		_ = ecf.Decode(resp.Result.Data, &e)
	}
	return resp.Status, e.Code
}

// TestHole860_HistoryUndecodableCap — not A-67: the class fixed in core/tree
// at 2026-11-19 (checkPathPerm), present in checkHistoryAccess: a caller
// capability that is present and does not decode skips the Level 2 path
// check ("can't decode capability — skip path check"). The fix must refuse.
func TestHole860_HistoryUndecodableCap(t *testing.T) {
	h, cs, nsli, path, h1 := rollbackRig(t)
	garbage, _ := entity.NewEntity("system/capability/token", cbor.RawMessage{0x01})
	if st, _ := rollback(t, h, cs, nsli, garbage, path, h1); st != 403 {
		t.Errorf("rollback under an undecodable caller capability: got %d, want 403", st)
	}
}
