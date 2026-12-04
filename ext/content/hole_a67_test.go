package content

import (
	"context"
	"encoding/hex"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// contentGet runs system/content:get for hashes against namespace ns.
func (e *testEnv) contentGet(t *testing.T, ns string, hs ...hash.Hash) (*handler.Response, types.ContentGetResponseData) {
	t.Helper()
	p, err := types.ContentGetRequestData{Hashes: hs}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	hctx := e.hctx()
	hctx.Resource = &types.ResourceTarget{Targets: []string{ns}}
	resp, err := e.handler.Handle(context.Background(), &handler.Request{Operation: "get", Params: p, Context: hctx})
	if err != nil {
		t.Fatal(err)
	}
	var data types.ContentGetResponseData
	if resp.Status == 200 {
		if err := ecf.Decode(resp.Result.Data, &data); err != nil {
			t.Fatal(err)
		}
	}
	return resp, data
}

// TestHoleA67_ContentGetServesAnyHeldHash — EXTENSION-CONTENT §6.2 `get` under
// the namespace-scoped topology (§6.4.1 production default, §6.4.2), A-67
// DRAFT 2 §3 row "CONTENT §6.2 get" (Amendment 1); core -L L1-L3 with
// Amendment 1 (the namespace is the operation's declared anchor).
//
// The hole: handleGet checks the namespace resource, then serves every
// requested hash from the peer's one content store. A caller with content
// `get` on system/content/public receives X, which is bound only at the tree
// path private/note, and Y, which was ingested into a different namespace.
// No write is needed: knowing the hash is the whole attack.
//
// What the fix must make true: under the namespace-scoped topology a hash is
// served only when it is bound at {namespace}/{hex(H)}; any other hash is in
// `missing`, with nothing in `included`, exactly as a hash the peer does not
// hold. A hash ingested into the requested namespace is still found.
func TestHoleA67_ContentGetServesAnyHeldHash(t *testing.T) {
	env := newTestEnv(t)
	const ns = "system/content/public"

	x, _ := entity.NewEntity("test/marker", cbor.RawMessage{0x61, 'x'})
	env.cs.Put(x)
	env.nsLI.Set("private/note", x.ContentHash)

	y, _ := entity.NewEntity("test/marker", cbor.RawMessage{0x61, 'y'})
	env.cs.Put(y)
	env.nsLI.Set("system/content/orgs/other/"+hex.EncodeToString(y.ContentHash.Bytes()), y.ContentHash)

	mine, _ := entity.NewEntity("test/marker", cbor.RawMessage{0x61, 'm'})
	env.cs.Put(mine)
	env.nsLI.Set(ns+"/"+hex.EncodeToString(mine.ContentHash.Bytes()), mine.ContentHash)

	absent, _ := entity.NewEntity("test/marker", cbor.RawMessage{0x61, 'a'})

	// Control: a hash bound under the requested namespace is served.
	if _, d := env.contentGet(t, ns, mine.ContentHash); len(d.Found) != 1 {
		t.Fatalf("control: a hash bound at %s/{hex} must be found, got found=%d missing=%d", ns, len(d.Found), len(d.Missing))
	}

	notHeldResp, notHeld := env.contentGet(t, ns, absent.ContentHash)
	for _, tc := range []struct {
		name string
		h    hash.Hash
	}{
		{"bound only at a tree path the caller cannot read", x.ContentHash},
		{"ingested into another namespace", y.ContentHash},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, got := env.contentGet(t, ns, tc.h)
			if _, served := resp.Included[tc.h]; served {
				t.Errorf("system/content:get on %s served the bytes of a hash not bound under it", ns)
			}
			if resp.Status != notHeldResp.Status || len(got.Found) != len(notHeld.Found) ||
				len(got.Missing) != len(notHeld.Missing) || len(resp.Included) != len(notHeldResp.Included) {
				t.Errorf("held-but-not-in-namespace answers status=%d found=%d missing=%d included=%d; not held answers status=%d found=%d missing=%d included=%d: they must be identical",
					resp.Status, len(got.Found), len(got.Missing), len(resp.Included),
					notHeldResp.Status, len(notHeld.Found), len(notHeld.Missing), len(notHeldResp.Included))
			}
		})
	}
}

// TestHoleA67_ContentGetInlineIncludeFollowsUnadmittedChunk — EXTENSION-CONTENT
// §4.3 inline-include under §6.2 `get` (A-67 DRAFT 2 §3 row "CONTENT §4.4" and
// §4 "a held chunk no longer completes a blob"; -L "follows a reference from
// an entity the request supplied").
//
// The hole: a blob at or below the inline threshold is served with every
// chunk it lists that the store holds. The blob's chunk list is
// caller-authored: a caller ingests (or supplies) a small blob naming chunk C,
// which the peer holds only for someone else, and content:get of its own blob
// returns C's bytes. This is a second road past any per-hash namespace check
// on `get` itself: the blob IS bound in the caller's namespace.
//
// What the fix must make true: a chunk rides inline only if it is itself
// admitted (bound under the namespace, or supplied); otherwise it is not in
// `included`.
func TestHoleA67_ContentGetInlineIncludeFollowsUnadmittedChunk(t *testing.T) {
	env := newTestEnv(t)
	const ns = "system/content/public"
	chunk, _ := types.ContentChunkData{Payload: []byte("someone else's chunk")}.ToEntity()
	env.cs.Put(chunk)
	env.nsLI.Set("private/chunk", chunk.ContentHash)

	blob, _ := types.ContentBlobData{TotalSize: 20, ChunkSize: 20, Chunking: types.ChunkingFixed,
		Chunks: []hash.Hash{chunk.ContentHash}}.ToEntity()
	env.cs.Put(blob)
	env.nsLI.Set(ns+"/"+hex.EncodeToString(blob.ContentHash.Bytes()), blob.ContentHash)

	resp, d := env.contentGet(t, ns, blob.ContentHash)
	if len(d.Found) != 1 {
		t.Fatalf("rig: the caller's own blob, bound under %s, must be found (found=%d)", ns, len(d.Found))
	}
	if _, served := resp.Included[chunk.ContentHash]; served {
		t.Error("content:get inline-included a chunk the caller never supplied and that is not bound under the namespace")
	}
}
