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
	"go.entitychurch.org/entity-core-go/ext/content"
)

// A-67 §15.5 (arch ROUTING-2026-11-22-a §5 item 7): DOMAIN-LOCAL-FILES §4.3
// content-mode `write` reassembled any blob this peer holds by its hash, so a
// caller holding `write` alone could copy any held blob into a file it can
// read. The hash admits only as core -L Amendment 5 item 3 says:
//
//	(a) bound at {namespace}/{hex(H)} with `get` of that leaf passing in
//	    system/content's frame for the principal, or
//	(b) supplied in the request's `included`.
//
// Otherwise 404 content_not_found, the not-held answer, and no file written.
// Each chunk the blob lists is a hash too (Amendment 5 item 4: a hash inside
// an entity admits nothing by itself), so each is admitted the same way.

// writerCap grants the caller local/files write under the test root and
// system/content get on system/content/*, minus the given leaves.
func writerCap(t *testing.T, exclude ...string) entity.Entity {
	t.Helper()
	ent, err := types.CapabilityTokenData{
		Grants: []types.GrantEntry{
			{
				Handlers:   types.CapabilityScope{Include: []string{handlerPattern}},
				Operations: types.CapabilityScope{Include: []string{"write"}},
				Resources:  types.CapabilityScope{Include: []string{"local/files/*"}},
			},
			{
				Handlers:   types.CapabilityScope{Include: []string{"system/content"}},
				Operations: types.CapabilityScope{Include: []string{"get"}},
				Resources:  types.CapabilityScope{Include: []string{contentNamespace + "/*"}, Exclude: exclude},
			},
		},
		CreatedAt: 1000,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return ent
}

type contentWriteFixture struct {
	t      *testing.T
	h      *Handler
	hctx   *handler.HandlerContext
	dir    string
	blob   hash.Hash
	blobE  entity.Entity
	chunks map[hash.Hash]entity.Entity
}

func newContentWriteFixture(t *testing.T, body string) *contentWriteFixture {
	h, hctx, dir := newTestHandler(t)
	blob := ingestTestBlob(t, hctx.Store, []byte(body))
	blobE, _ := hctx.Store.Get(blob)
	var bd types.ContentBlobData
	if err := ecf.Decode(blobE.Data, &bd); err != nil {
		t.Fatal(err)
	}
	chunks := map[hash.Hash]entity.Entity{}
	for _, c := range bd.Chunks {
		ce, ok := hctx.Store.Get(c)
		if !ok {
			t.Fatal("chunk not held")
		}
		chunks[c] = ce
	}
	return &contentWriteFixture{t: t, h: h, hctx: hctx, dir: dir, blob: blob, blobE: blobE, chunks: chunks}
}

// bindInContent binds the blob and every chunk at {system/content}/{hex}, as
// a system/content:ingest into the default namespace does.
func (f *contentWriteFixture) bindInContent() {
	f.hctx.LocationIndex.Set(content.BindingPath(contentNamespace, f.blob), f.blob)
	for c := range f.chunks {
		f.hctx.LocationIndex.Set(content.BindingPath(contentNamespace, c), c)
	}
}

func (f *contentWriteFixture) closure() map[hash.Hash]entity.Entity {
	out := map[hash.Hash]entity.Entity{f.blob: f.blobE}
	for c, e := range f.chunks {
		out[c] = e
	}
	return out
}

func (f *contentWriteFixture) write(capEnt entity.Entity, included map[hash.Hash]entity.Entity, name string, h0 hash.Hash) *handler.Response {
	f.t.Helper()
	hc := *withResource(f.hctx, "local/files/test/"+name)
	hc.CallerCapability = capEnt
	hc.Included = included
	resp, err := f.h.Handle(context.Background(), &handler.Request{
		Operation: "write",
		Params:    makeWriteParamsContent(h0, false),
		Context:   &hc,
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return resp
}

func (f *contentWriteFixture) onDisk(name string) bool {
	_, err := os.Stat(filepath.Join(f.dir, name))
	return err == nil
}

func errCode(resp *handler.Response) string {
	if ed, err := types.ErrorDataFromEntity(resp.Result); err == nil {
		return ed.Code
	}
	return ""
}

// assertNotHeld checks resp answers exactly as a hash this peer does not
// hold, and that nothing was written or bound at name.
func (f *contentWriteFixture) assertNotHeld(label string, resp *handler.Response, name string) {
	f.t.Helper()
	if resp.Status != 404 || errCode(resp) != "content_not_found" {
		f.t.Errorf("%s: got %d/%q, want 404/content_not_found", label, resp.Status, errCode(resp))
	}
	if len(resp.Included) != 0 {
		f.t.Errorf("%s: included carries %d entities, want 0", label, len(resp.Included))
	}
	if f.onDisk(name) {
		f.t.Errorf("%s: a file was written", label)
	}
	if _, ok := f.hctx.LocationIndex.Get("local/files/test/" + name); ok {
		f.t.Errorf("%s: a file entity was bound", label)
	}
}

// TestA67_LocalFilesWriteByContent_AHeldBlobIsNotAdmittedByItsHash — the
// hole: a blob held for someone else (bound at private/doc, a tree path the
// caller was never given) is not reassembled onto disk. The answer is the
// not-held answer, byte for byte in status and code.
func TestA67_LocalFilesWriteByContent_AHeldBlobIsNotAdmittedByItsHash(t *testing.T) {
	f := newContentWriteFixture(t, "someone else's document\n")
	f.hctx.LocationIndex.Set("private/doc", f.blob)
	absent, _ := entity.NewEntity(types.TypeContentBlob, cbor.RawMessage{0xa0})
	capEnt := writerCap(t)

	notHeld := f.write(capEnt, nil, "absent.txt", absent.ContentHash)
	f.assertNotHeld("not held", notHeld, "absent.txt")
	got := f.write(capEnt, nil, "stolen.txt", f.blob)
	f.assertNotHeld("held, unbound in system/content, unsupplied", got, "stolen.txt")

	// No principal on a request dispatch reads nothing either.
	f.assertNotHeld("no principal", f.write(entity.Entity{}, nil, "anon.txt", f.blob), "anon.txt")
}

// TestA67_LocalFilesWriteByContent_ArmA_BoundAndReadableInSystemContent — arm
// (a) is the binding AND the principal's get of the leaf in system/content's
// frame: a blob bound at system/content/{hex(H)} whose leaf the caller's
// grant excludes answers as not held. Its control is arm (a) itself.
func TestA67_LocalFilesWriteByContent_ArmA_BoundAndReadableInSystemContent(t *testing.T) {
	f := newContentWriteFixture(t, "bound in the default namespace\n")
	f.bindInContent()

	excluded := writerCap(t, content.BindingPath(contentNamespace, f.blob))
	f.assertNotHeld("blob leaf excluded", f.write(excluded, nil, "excluded.txt", f.blob), "excluded.txt")

	var aChunk hash.Hash
	for c := range f.chunks {
		aChunk = c
	}
	chunkExcluded := writerCap(t, content.BindingPath(contentNamespace, aChunk))
	f.assertNotHeld("chunk leaf excluded", f.write(chunkExcluded, nil, "chunkx.txt", f.blob), "chunkx.txt")

	// Control (a): the grant covers every leaf → written.
	resp := f.write(writerCap(t), nil, "mine.txt", f.blob)
	if resp.Status != 200 {
		t.Fatalf("control (a): got %d/%q, want 200", resp.Status, errCode(resp))
	}
	disk, err := os.ReadFile(filepath.Join(f.dir, "mine.txt"))
	if err != nil || string(disk) != "bound in the default namespace\n" {
		t.Fatalf("control (a): disk = %q, %v", disk, err)
	}
}

// TestA67_LocalFilesWriteByContent_ArmB_Supplied — arm (b): the blob and its
// chunks carried in `included` are admitted, whether or not the peer held
// them, and are persisted for the file entity that references them. A blob
// carried WITHOUT its chunks, where the chunks are held but not readable, is
// not admitted: a carried blob's chunk list is the author's claim.
func TestA67_LocalFilesWriteByContent_ArmB_Supplied(t *testing.T) {
	f := newContentWriteFixture(t, "carried by the caller\n")
	capEnt := writerCap(t)

	onlyBlob := map[hash.Hash]entity.Entity{f.blob: f.blobE}
	f.assertNotHeld("blob carried, chunks held but unsupplied", f.write(capEnt, onlyBlob, "half.txt", f.blob), "half.txt")

	resp := f.write(capEnt, f.closure(), "carried.txt", f.blob)
	if resp.Status != 200 {
		t.Fatalf("control (b): got %d/%q, want 200", resp.Status, errCode(resp))
	}
	disk, err := os.ReadFile(filepath.Join(f.dir, "carried.txt"))
	if err != nil || string(disk) != "carried by the caller\n" {
		t.Fatalf("control (b): disk = %q, %v", disk, err)
	}

	// Supplied and never held: admitted, and persisted.
	g := newContentWriteFixture(t, "fresh bytes, never held here\n")
	closure := g.closure()
	_, hctx2, dir2 := newTestHandler(t)
	g.hctx, g.dir = hctx2, dir2
	g.h = testHandler(nil)
	if err := g.h.AddRoot("test", RootConfigData{Prefix: "local/files/test/", FilesystemRoot: dir2}, hctx2.Store, hctx2.LocationIndex); err != nil {
		t.Fatal(err)
	}
	if _, held := hctx2.Store.Get(g.blob); held {
		t.Fatal("fixture: the second store must not hold the blob")
	}
	resp = g.write(capEnt, closure, "fresh.txt", g.blob)
	if resp.Status != 200 {
		t.Fatalf("supplied, not held: got %d/%q, want 200", resp.Status, errCode(resp))
	}
	if _, held := hctx2.Store.Get(g.blob); !held {
		t.Error("supplied blob was not persisted for the file entity that references it")
	}
}

// TestA67_LocalFilesWriteByContent_ASuppliedNonBlobIsInvalidParams — A-67
// §15.6's wrong-type row applied here: the caller sent the bytes, so naming
// their type discloses nothing → 400 invalid_params, no file. A non-blob the
// caller only NAMES answers as not held.
func TestA67_LocalFilesWriteByContent_ASuppliedNonBlobIsInvalidParams(t *testing.T) {
	f := newContentWriteFixture(t, "x\n")
	notBlob, _ := entity.NewEntity("test/marker", cbor.RawMessage{0x61, 'm'})
	resp := f.write(writerCap(t), map[hash.Hash]entity.Entity{notBlob.ContentHash: notBlob}, "marker.txt", notBlob.ContentHash)
	if resp.Status != 400 || errCode(resp) != "invalid_params" {
		t.Fatalf("supplied non-blob: got %d/%q, want 400/invalid_params", resp.Status, errCode(resp))
	}
	if f.onDisk("marker.txt") {
		t.Fatal("supplied non-blob: a file was written")
	}
	f.hctx.Store.Put(notBlob)
	f.assertNotHeld("held non-blob, named only", f.write(writerCap(t), nil, "marker2.txt", notBlob.ContentHash), "marker2.txt")
}

// TestA67_LocalFilesWriteByContent_ASuppliedNonChunkPersistsNothing: a
// supplied blob listing a supplied entity that is not a system/content/chunk
// is the wrong-type row for the chunk (400 invalid_params), decided at
// admission, so the refused write persists none of what it was supplied
// (A-67 §14.1: a refused operation persists none of it). Before, the
// non-chunk was admitted, both entities were stored, and reassembly failed
// 500 afterwards.
func TestA67_LocalFilesWriteByContent_ASuppliedNonChunkPersistsNothing(t *testing.T) {
	f := newContentWriteFixture(t, "x\n")
	notChunk, _ := entity.NewEntity("test/marker", cbor.RawMessage{0x61, 'c'})
	// Well-formed (CONTENT 3.9 §2.1: one size per chunk, summing to total_size), so
	// the row it drives is the wrong-type chunk, not a malformed blob.
	blobE, err := types.ContentBlobData{TotalSize: 1, ChunkSize: 1, Chunks: []hash.Hash{notChunk.ContentHash}, Sizes: []uint64{1}}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	inc := map[hash.Hash]entity.Entity{blobE.ContentHash: blobE, notChunk.ContentHash: notChunk}
	resp := f.write(writerCap(t), inc, "bad-chunk.txt", blobE.ContentHash)
	if resp.Status != 400 || errCode(resp) != "invalid_params" {
		t.Fatalf("supplied non-chunk: got %d/%q, want 400/invalid_params", resp.Status, errCode(resp))
	}
	if f.onDisk("bad-chunk.txt") {
		t.Fatal("supplied non-chunk: a file was written")
	}
	for _, e := range []entity.Entity{blobE, notChunk} {
		if _, held := f.hctx.Store.Get(e.ContentHash); held {
			t.Errorf("refused write persisted supplied %s", e.Type)
		}
	}
}
