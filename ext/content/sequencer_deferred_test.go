package content

import (
	"context"
	"errors"
	"strings"
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/content/chunker"
)

// The caller half of PROPOSAL-A-RESPONSE-THAT-STOPS-AT-THE-FRAME-BUDGET-DEFERS-
// THE-REST-AND-MISSING-STAYS-TERMINAL DRAFT 2 (§7 step 1): EnsureClosure re-asks
// for `deferred` (D-4) and does not re-ask for `too_large` (D-5).

// fourChunkBlob seeds remote with a blob of four chunks and returns its hash and
// chunk hashes.
func fourChunkBlob(t *testing.T, remote store.ContentStore) (hash.Hash, []hash.Hash) {
	t.Helper()
	body := make([]byte, 4096)
	for i := range body {
		body[i] = byte(i*7 + i/256) // not periodic: four distinct chunks
	}
	ranges := []chunker.ChunkRange{{Start: 0, End: 1024}, {Start: 1024, End: 2048}, {Start: 2048, End: 3072}, {Start: 3072, End: 4096}}
	blobHash, err := StoreBlob(body, ranges, types.ChunkingFastCDC, types.DefaultChunkSize, remote)
	if err != nil {
		t.Fatalf("seed remote: %v", err)
	}
	blobEnt, _ := remote.Get(blobHash)
	chunks, err := blobChunkHashes(blobEnt)
	if err != nil || len(chunks) != 4 {
		t.Fatalf("want 4 chunks, got %d (%v)", len(chunks), err)
	}
	return blobHash, chunks
}

// deferringDispatcher serves at most perCall entities per request and lists
// the rest of what it holds in `deferred`, never `missing` (D-1). Any hash in
// tooLarge is answered in `missing` and `too_large` (D-5), and every request
// naming it is counted.
type deferringDispatcher struct {
	cs, remote  store.ContentStore
	perCall     int
	tooLarge    hash.Hash
	askedTooBig int
}

func (d *deferringDispatcher) Store() store.ContentStore { return d.cs }

func (d *deferringDispatcher) Execute(ctx context.Context, req handler.ExecuteRequest) (handler.ExecuteResponse, error) {
	var getReq types.ContentGetRequestData
	if err := decodeRequestParams(req, &getReq); err != nil {
		return handler.ExecuteResponse{Status: 400}, nil
	}
	var r types.ContentGetResponseData
	r.Found, r.Missing = []hash.Hash{}, []hash.Hash{}
	inc := map[hash.Hash]entity.Entity{}
	for _, h := range getReq.Hashes {
		if h == d.tooLarge {
			d.askedTooBig++
			r.Missing = append(r.Missing, h)
			r.TooLarge = append(r.TooLarge, h)
			continue
		}
		ent, ok := d.remote.Get(h)
		switch {
		case !ok:
			r.Missing = append(r.Missing, h)
		case len(inc) >= d.perCall:
			r.Deferred = append(r.Deferred, h)
		default:
			r.Found = append(r.Found, h)
			inc[h] = ent
		}
	}
	res, _ := r.ToEntity()
	return handler.ExecuteResponse{Status: 200, Result: res, Included: inc}, nil
}

// TestEnsureClosure_ReasksDeferred: a responder that spills into `deferred`
// (DRAFT 2's responder) still completes the closure. This is what makes step 2
// safe at go's callers.
func TestEnsureClosure_ReasksDeferred(t *testing.T) {
	remote := store.NewMemoryContentStore()
	blobHash, chunks := fourChunkBlob(t, remote)
	local := store.NewMemoryContentStore()
	d := &deferringDispatcher{cs: local, remote: remote, perCall: 1}
	if err := EnsureClosure(context.Background(), d, blobHash, "system/content"); err != nil {
		t.Fatalf("EnsureClosure over a deferring responder: %v", err)
	}
	for _, c := range chunks {
		if _, ok := local.Get(c); !ok {
			t.Fatalf("chunk %s not local after EnsureClosure", c)
		}
	}
}

// TestEnsureClosure_TooLargeStopsAndSaysWhy: a chunk the responder lists in
// `too_large` ends the closure at once with 502 entity_too_large, is asked for once,
// and the rest of that batch is kept.
//
// Mutation witness: drop the too_large check in fetchOnce and the next round
// asks for the chunk alone, gets nothing, and answers 404 not_found ("not
// delivered") — the assertions on the code and on askedTooBig red.
func TestEnsureClosure_TooLargeStopsAndSaysWhy(t *testing.T) {
	remote := store.NewMemoryContentStore()
	blobHash, chunks := fourChunkBlob(t, remote)
	local := store.NewMemoryContentStore()
	d := &deferringDispatcher{cs: local, remote: remote, perCall: 16, tooLarge: chunks[1]}

	err := EnsureClosure(context.Background(), d, blobHash, "system/content")
	var se *StatusError
	if !errors.As(err, &se) {
		t.Fatalf("want a StatusError, got %v", err)
	}
	if se.Status != 502 || se.Code != "entity_too_large" {
		t.Fatalf("want 502 %s, got %d %s (%s)", "entity_too_large", se.Status, se.Code, se.Message)
	}
	if !strings.Contains(se.Message, "too large to fetch over this connection") {
		t.Fatalf("the error must say why: %q", se.Message)
	}
	if d.askedTooBig != 1 {
		t.Fatalf("a too_large hash must not be asked for again on the connection: asked %d times", d.askedTooBig)
	}
	for _, c := range []hash.Hash{chunks[0], chunks[2], chunks[3]} {
		if _, ok := local.Get(c); !ok {
			t.Fatalf("chunk %s served beside the too_large one was not kept", c)
		}
	}

	// Control: the same responder without a too_large chunk completes.
	d2 := &deferringDispatcher{cs: store.NewMemoryContentStore(), remote: remote, perCall: 16}
	if err := EnsureClosure(context.Background(), d2, blobHash, "system/content"); err != nil {
		t.Fatalf("control: %v", err)
	}
}
