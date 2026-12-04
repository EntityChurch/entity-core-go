package continuation

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// TestResumeDispatchesUnderTheResumersCapability pins EXTENSION-CONTINUATION
// §3.7 as folded at 0.8.3.26 (arch revision 15 ruling 3): resume dispatches
// its target under the resumer's presented capability, both as the level-1
// check and as the dispatched request's caller — never under the continuation
// handler's own grant.
func TestResumeDispatchesUnderTheResumersCapability(t *testing.T) {
	h := NewHandler()
	hctx := newTestContext()
	resumerCap, err := types.CapabilityTokenData{Grants: []types.GrantEntry{}, CreatedAt: 1}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	hctx.CallerCapability = resumerCap

	var got handler.ExecuteOpts
	hctx.Execute = func(_ context.Context, _, _ string, _ entity.Entity, opts ...handler.ExecuteOption) (*handler.Response, error) {
		for _, o := range opts {
			o(&got)
		}
		raw, _ := ecf.Encode(map[string]interface{}{"resumed": true})
		res, _ := entity.NewEntity("primitive/any", cbor.RawMessage(raw))
		return &handler.Response{Status: 200, Result: res}, nil
	}
	paramsRaw, _ := ecf.Encode(map[string]interface{}{"key": "value"})
	storeSuspended(t, hctx, "system/continuation/suspended/r", types.ContinuationSuspendedData{
		Target: "system/tree", Operation: "put", Params: cbor.RawMessage(paramsRaw),
		Reason: "ttl_exhausted", ChainID: "chain-r", OriginalAuthor: hash.Hash{Algorithm: hash.AlgorithmSHA256},
		SuspendedAt: 1709500000000,
	})
	params, _ := types.ContinuationResumeRequestData{}.ToEntity()
	hctx.Resource = &types.ResourceTarget{Targets: []string{"system/continuation/suspended/r"}}
	resp, err := h.Handle(context.Background(), &handler.Request{
		Path: "system/continuation/suspended/r", Operation: "resume", Params: params, Context: hctx,
	})
	if err != nil || resp.Status != 200 {
		t.Fatalf("resume: %v %v", resp, err)
	}
	if got.Capability.ContentHash != resumerCap.ContentHash {
		t.Fatal("resume's level-1 check is not the resumer's capability")
	}
	if got.CallerCapabilityOverride.ContentHash != resumerCap.ContentHash {
		t.Fatal("resume's dispatched caller is not the resumer")
	}
}
