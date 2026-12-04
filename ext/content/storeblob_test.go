package content

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/content/chunker"

	"github.com/fxamacker/cbor/v2"
)

// StoreBlob is store-only, and says so (workbench-go
// ROUTING-2026-11-20-b, K-20b-1): content it writes reads back from the local
// store and is NOT held to system/content:get, because get admits a hash only
// as bound under its namespace (§6.4.2). BindingPath is exactly where a
// dispatched ingest binds, so a composer can complete §6.4.1 without
// re-deriving the 66-hex shape.
func TestStoreBlob_IsNotServableUntilIngestBindsItAtBindingPath(t *testing.T) {
	env := newTestEnv(t)
	body := []byte("store-only is not servable")
	h, err := StoreBlob(body, []chunker.ChunkRange{{Start: 0, End: uint64(len(body))}},
		types.ChunkingFastCDC, types.DefaultChunkSize, env.cs)
	if err != nil {
		t.Fatal(err)
	}
	if !env.cs.Has(h) {
		t.Fatal("StoreBlob did not write the content store")
	}

	get := func() bool {
		t.Helper()
		params, err := types.ContentGetRequestData{Hashes: []hash.Hash{h}}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		resp, err := env.handler.Handle(context.Background(), &handler.Request{
			Operation: "get", Params: params, Context: env.hctx(),
		})
		if err != nil {
			t.Fatal(err)
		}
		_, ok := resp.Included[h]
		return ok
	}
	if get() {
		t.Fatal("a StoreBlob blob was served by get: it was never bound under the namespace")
	}

	blob, _ := env.cs.Get(h)
	raw, err := ecf.Encode(blob)
	if err != nil {
		t.Fatal(err)
	}
	rm := cbor.RawMessage(raw)
	params, _ := types.ContentIngestRequestData{Entity: &rm}.ToEntity()
	resp, err := env.handler.Handle(context.Background(), &handler.Request{
		Operation: "ingest", Params: params, Context: env.hctx(),
	})
	if err != nil || resp.Status != 200 {
		t.Fatalf("ingest: status %v err %v", resp, err)
	}
	if bound, ok := env.nsLI.Get(BindingPath("system/content", h)); !ok || bound != h {
		t.Fatalf("ingest did not bind at BindingPath(%q, H) = %q", "system/content", BindingPath("system/content", h))
	}
	if !get() {
		t.Error("after ingest bound it, get still did not serve the blob")
	}
}
