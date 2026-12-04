//go:build holes

package localfiles

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestHoleA67_LocalFilesWriteByContent — DOMAIN-LOCAL-FILES §4.3 `write`,
// content mode (A-67 DRAFT 2 §1 row "LOCAL-FILES write", carried by the v1.6
// proposal §3.2 item 6; core -L L1-L3).
//
// The hole: `content: H` is resolved with Store.Get(H), so any blob the peer
// holds (here bound at private/doc, a tree path the caller was never given)
// is reassembled onto disk at the caller's path, bound there as a file
// entity, and returned with its chunks in `included`. The caller needs only
// the hash.
//
// What the fix must make true: the op names no path for H, so H is admitted
// only if supplied in this request (the blob and its chunks in `included`).
// Otherwise 404 content_not_found, the same as a hash the peer does not
// hold: no file written, nothing included. With the blob carried, the write
// succeeds.
func TestHoleA67_LocalFilesWriteByContent(t *testing.T) {
	h, hctx, tmpDir := newTestHandler(t)
	held := ingestTestBlob(t, hctx.Store, []byte("someone else's document\n"))
	hctx.LocationIndex.Set("private/doc", held)
	absentEnt, _ := entity.NewEntity(types.TypeContentBlob, cbor.RawMessage{0xa0})

	write := func(hctx *handler.HandlerContext, name string, h0 hash.Hash) *handler.Response {
		resp, err := h.Handle(context.Background(), &handler.Request{
			Operation: "write",
			Params:    makeWriteParamsContent(h0, false),
			Context:   withResource(hctx, "local/files/test/"+name),
		})
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	code := func(resp *handler.Response) string {
		if ed, err := types.ErrorDataFromEntity(resp.Result); err == nil {
			return ed.Code
		}
		return ""
	}

	notHeld := write(hctx, "absent.txt", absentEnt.ContentHash)
	got := write(hctx, "stolen.txt", held)
	if _, err := os.Stat(filepath.Join(tmpDir, "stolen.txt")); err == nil {
		t.Error("content-mode write reassembled a blob the caller never supplied onto disk")
	}
	if _, inc := got.Included[held]; inc {
		t.Error("content-mode write returned an unsupplied blob in included")
	}
	if got.Status != notHeld.Status || code(got) != code(notHeld) || len(got.Included) != len(notHeld.Included) {
		t.Errorf("held-but-unsupplied answers %d/%q included=%d, not held answers %d/%q included=%d: they must be identical",
			got.Status, code(got), len(got.Included), notHeld.Status, code(notHeld), len(notHeld.Included))
	}

	// Control: the same write carrying the blob and its chunks is admitted.
	blobEnt, _ := hctx.Store.Get(held)
	var blob types.ContentBlobData
	if err := ecf.Decode(blobEnt.Data, &blob); err != nil {
		t.Fatal(err)
	}
	carried := map[hash.Hash]entity.Entity{held: blobEnt}
	for _, c := range blob.Chunks {
		ce, _ := hctx.Store.Get(c)
		carried[c] = ce
	}
	sup := *hctx
	sup.Included = carried
	if resp := write(&sup, "mine.txt", held); resp.Status != 200 {
		t.Errorf("control: a content-mode write whose blob is carried must succeed, got %d", resp.Status)
	}
}
