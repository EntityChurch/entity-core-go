package hostfilesystem

import (
	"math/rand"
	"os"
	"path/filepath"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/types"
)

type budgetConn struct{ b uint64 }

func (c budgetConn) EffectiveFrameBudget() uint64 { return c.b }

// TestGetRequest_DefersWhatDoesNotFit is K1 step 2 at host/filesystem (the
// frame-budget proposal DRAFT 2 D-1): a get-request whose chunks exceed the
// connection's budget serves a request-order prefix and lists the rest in
// deferred, never missing (every requested chunk is in the blob and held).
//
// Mutation witness: route the spill back to Missing and the deferred and
// "missing must be empty" assertions red.
func TestGetRequest_DefersWhatDoesNotFit(t *testing.T) {
	h, hctx, shared, _ := twoFolders(t)
	body := make([]byte, 3<<20)
	rand.New(rand.NewSource(7)).Read(body)
	if err := os.WriteFile(filepath.Join(shared, "big.bin"), body, 0o644); err != nil {
		t.Fatal(err)
	}
	fd := readFile(t, h, hctx, "host/filesystem/shared/big.bin")
	chunks := blobChunks(t, hctx.Store, fd.Content)
	if len(chunks) < 3 {
		t.Fatalf("want at least 3 chunks, got %d", len(chunks))
	}
	first, _ := hctx.Store.Get(chunks[0])
	raw, _ := ecf.Encode(first)
	// Room for the first chunk and not the second.
	hctx.ConnectionState = budgetConn{64*1024 + 80*uint64(len(chunks)) + uint64(len(raw)) + 16}

	resp, e := getRequest(t, h, hctx, "host/filesystem/shared/big.bin", fd.Content, chunks)
	if resp.Status != 200 {
		t.Fatalf("get-request: %d %s", resp.Status, e.Code)
	}
	var out types.ContentGetResponseData
	if err := ecf.Decode(resp.Result.Data, &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Found) != 1 || out.Found[0] != chunks[0] {
		t.Fatalf("found %d, want the first chunk only", len(out.Found))
	}
	if len(out.Missing) != 0 || len(out.TooLarge) != 0 {
		t.Fatalf("a held chunk left out at the budget must not be missing: missing=%d too_large=%d", len(out.Missing), len(out.TooLarge))
	}
	if len(out.Deferred) != len(chunks)-1 || out.Deferred[0] != chunks[1] {
		t.Fatalf("deferred %d, want the other %d in request order", len(out.Deferred), len(chunks)-1)
	}
	if len(resp.Included) != 1 {
		t.Fatalf("included %d entities, want 1", len(resp.Included))
	}
}
