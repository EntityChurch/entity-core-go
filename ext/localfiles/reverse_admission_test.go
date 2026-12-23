package localfiles

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/content"
)

// binding-admission Amendment 4 (§16.1; arch ROUTING-2026-11-23-a §2.1): the
// reverse write loaded the blob a tree writer named and wrote it to disk with
// no admission check, so a tree:put of a file entity under a mapped prefix
// was a read of this peer's store: name any held blob's hash, and its bytes
// land on disk at a path the writer holds. The blob and every chunk it lists
// are admitted only for the principal whose tree write placed the binding —
// supplied in that write, or bound in system/content and readable by that
// principal. Otherwise the disk is unchanged.
//
// The mutation context in these tests is the one core builds: the tree write
// goes through HandlerContext.TreeSet, and the event carries what it built.

// capturingIndex records the mutation context of the last contextual write.
type capturingIndex struct {
	store.LocationIndex
	last *store.MutationContext
}

func (c *capturingIndex) SetWithContext(p string, h hash.Hash, mc *store.MutationContext) (*store.CascadeResult, error) {
	c.last = mc
	return nil, c.LocationIndex.Set(p, h)
}

func (c *capturingIndex) RemoveWithContext(p string, mc *store.MutationContext) (hash.Hash, bool, *store.CascadeResult, error) {
	c.last = mc
	h, ok, err := c.LocationIndex.Remove(p)
	return h, ok, nil, err
}

type reverseFixture struct {
	t      *testing.T
	h      *Handler
	cs     store.ContentStore
	li     store.LocationIndex
	dir    string
	events chan store.TreeChangeEvent
}

func newReverseFixture(t *testing.T) *reverseFixture {
	t.Helper()
	dir := t.TempDir()
	cs := store.NewMemoryContentStore()
	li := store.NewMemoryLocationIndex()
	h := testHandler(nil)
	if err := h.AddRoot("rev", RootConfigData{Prefix: "local/files/rev/", FilesystemRoot: dir}, cs, li); err != nil {
		t.Fatal(err)
	}
	events := make(chan store.TreeChangeEvent, 16)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	h.StartReverseWrite(ctx, events, cs, li, revTestPeerID)
	return &reverseFixture{t: t, h: h, cs: cs, li: li, dir: dir, events: events}
}

// blob builds and holds a blob of body; it returns the blob's closure.
func (f *reverseFixture) blob(body string) (hash.Hash, map[hash.Hash]entity.Entity) {
	f.t.Helper()
	bh := ingestTestBlob(f.t, f.cs, []byte(body))
	be, _ := f.cs.Get(bh)
	out := map[hash.Hash]entity.Entity{bh: be}
	var bd types.ContentBlobData
	if err := ecf.Decode(be.Data, &bd); err != nil {
		f.t.Fatal(err)
	}
	for _, c := range bd.Chunks {
		ce, _ := f.cs.Get(c)
		out[c] = ce
	}
	return bh, out
}

// bindInContent binds each hash at system/content/{hex}, in the local
// namespace, as an ingest does.
func (f *reverseFixture) bindInContent(closure map[hash.Hash]entity.Entity) {
	for h := range closure {
		f.li.Set(store.QualifyPath(revTestPeerID, content.BindingPath(contentNamespace, h)), h)
	}
}

// treePut binds a file entity naming blob at local/files/rev/name, through
// core's TreeSet under the given principal and included, and delivers the
// event core's write produced.
func (f *reverseFixture) treePut(name string, blob hash.Hash, capEnt entity.Entity, origin handler.DispatchOrigin, included map[hash.Hash]entity.Entity) {
	f.t.Helper()
	fe, err := FileData{Path: name, Size: 1, Content: blob}.ToEntity()
	if err != nil {
		f.t.Fatal(err)
	}
	fh, _ := f.cs.Put(fe)
	ci := &capturingIndex{LocationIndex: f.li}
	hctx := &handler.HandlerContext{
		Store:            f.cs,
		LocationIndex:    ci,
		HandlerPattern:   "system/tree",
		CallerCapability: capEnt,
		Origin:           origin,
		Included:         included,
		LocalPeerID:      revTestPeerID,
	}
	treePath := "local/files/rev/" + name
	if _, err := hctx.TreeSet(treePath, fh, "put"); err != nil {
		f.t.Fatal(err)
	}
	if ci.last == nil {
		f.t.Fatal("TreeSet made no contextual write")
	}
	f.events <- store.TreeChangeEvent{
		Path:       "/" + revTestPeerID + "/" + treePath,
		PeerID:     revTestPeerID,
		Hash:       fh,
		ChangeType: store.ChangeCreated,
		Context:    ci.last,
	}
}

func (f *reverseFixture) eventuallyOnDisk(name, want string) {
	f.t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(filepath.Join(f.dir, name)); err == nil && string(b) == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	f.t.Fatalf("%s did not reach disk as %q", name, want)
}

// neverOnDisk waits out the loop by writing a control file after the
// refused one: events are processed in order, so once the control is on
// disk the refused event has been judged.
func (f *reverseFixture) neverOnDisk(name string) {
	f.t.Helper()
	ctl, closure := f.blob("settle " + name)
	f.treePut("settle-"+name, ctl, entity.Entity{}, handler.OriginPeer, closure)
	f.eventuallyOnDisk("settle-"+name, "settle "+name)
	if _, err := os.Stat(filepath.Join(f.dir, name)); err == nil {
		f.t.Errorf("%s was written to disk", name)
	}
}

// TestReverseWrite_ABlobTheWriterCannotReadLeavesTheDiskUnchanged is the
// row: a tree write under a mapped prefix that names a blob the writer
// cannot read writes nothing, with the control where the writer supplied it.
//
// Mutation witness: read the blob or a chunk from the store in reverseWrite
// instead of through admit, and every refusal here reds.
func TestReverseWrite_ABlobTheWriterCannotReadLeavesTheDiskUnchanged(t *testing.T) {
	f := newReverseFixture(t)
	secret, closure := f.blob("someone else's document\n")

	// Held, bound nowhere in system/content, not supplied.
	f.treePut("stolen.txt", secret, writerCap(t), handler.OriginRequest, nil)
	f.neverOnDisk("stolen.txt")

	// Bound in system/content, but the writer's grant excludes the leaf.
	f.bindInContent(closure)
	excluded := writerCap(t, content.BindingPath(contentNamespace, secret))
	f.treePut("excluded.txt", secret, excluded, handler.OriginRequest, nil)
	f.neverOnDisk("excluded.txt")

	// The blob is readable, one chunk is not: a chunk admits nothing by
	// riding inside an admitted blob.
	var aChunk hash.Hash
	for h := range closure {
		if h != secret {
			aChunk = h
		}
	}
	chunkx := writerCap(t, content.BindingPath(contentNamespace, aChunk))
	f.treePut("chunkx.txt", secret, chunkx, handler.OriginRequest, map[hash.Hash]entity.Entity{secret: closure[secret]})
	f.neverOnDisk("chunkx.txt")

	// No principal on a request dispatch reads nothing (core -C Amendment 1).
	f.treePut("anon.txt", secret, entity.Entity{}, handler.OriginRequest, nil)
	f.neverOnDisk("anon.txt")

	// A write whose writer is unknown admits nothing.
	fe, _ := FileData{Path: "unknown.txt", Size: 1, Content: secret}.ToEntity()
	fh, _ := f.cs.Put(fe)
	f.events <- store.TreeChangeEvent{Path: "/" + revTestPeerID + "/local/files/rev/unknown.txt", PeerID: revTestPeerID, Hash: fh, ChangeType: store.ChangeCreated}
	f.neverOnDisk("unknown.txt")
}

// TestReverseWrite_AdmittedBySupplyOrByReadableBinding is the control: the
// same blob is written when the writer supplied it, and when it is bound and
// the writer's grant reads every leaf.
func TestReverseWrite_AdmittedBySupplyOrByReadableBinding(t *testing.T) {
	f := newReverseFixture(t)
	b, closure := f.blob("mine to write\n")

	f.treePut("supplied.txt", b, writerCap(t), handler.OriginRequest, closure)
	f.eventuallyOnDisk("supplied.txt", "mine to write\n")

	f.bindInContent(closure)
	f.treePut("bound.txt", b, writerCap(t), handler.OriginRequest, nil)
	f.eventuallyOnDisk("bound.txt", "mine to write\n")
}

// TestReverseWrite_ASuppliedEntryIsKeyedByItsRecomputedHash: an `included`
// entry stored under a key that is not its content hash supplies nothing.
func TestReverseWrite_ASuppliedEntryIsKeyedByItsRecomputedHash(t *testing.T) {
	f := newReverseFixture(t)
	secret, _ := f.blob("held for someone else\n")
	decoy, decoyClosure := f.blob("the writer's own bytes\n")
	misKeyed := map[hash.Hash]entity.Entity{secret: decoyClosure[decoy]}
	for h, e := range decoyClosure {
		if h != decoy {
			misKeyed[h] = e
		}
	}
	f.treePut("miskeyed.txt", secret, writerCap(t), handler.OriginRequest, misKeyed)
	f.neverOnDisk("miskeyed.txt")
}

// ownActWrite binds blob and its chunks in system/content in the local
// namespace and returns the mutation context of the peer's own write: the
// loop tests' writer, which may read what it bound.
func ownActWrite(t *testing.T, cs store.ContentStore, li store.LocationIndex, blob hash.Hash) *store.MutationContext {
	t.Helper()
	be, ok := cs.Get(blob)
	if !ok {
		t.Fatal("blob not held")
	}
	var bd types.ContentBlobData
	if err := ecf.Decode(be.Data, &bd); err != nil {
		t.Fatal(err)
	}
	for _, h := range append([]hash.Hash{blob}, bd.Chunks...) {
		li.Set(store.QualifyPath(revTestPeerID, content.BindingPath(contentNamespace, h)), h)
	}
	hctx := &handler.HandlerContext{Origin: handler.OriginPeer, LocalPeerID: revTestPeerID}
	ci := &capturingIndex{LocationIndex: store.NewMemoryLocationIndex()}
	hctx.LocationIndex = ci
	if _, err := hctx.TreeSet("x", blob, "put"); err != nil {
		t.Fatal(err)
	}
	return ci.last
}
