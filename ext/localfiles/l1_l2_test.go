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
	"go.entitychurch.org/entity-core-go/ext/content/chunker"
)

// DOMAIN-LOCAL-FILES v1.6 DRAFT 4 §11a L-1 and L-2, with APP-CONVENTION-FILES
// F-2 and F-3: the record bound at a mount's path is app/files/file and
// carries nothing a disk observed, and bytes the bound record already names
// are not a write. Together they are what keeps a folder followed between
// peers from bouncing through the disk (LF-RECORD-PORTABLE, FILES-NO-BOUNCE):
// the reverse write's own disk write must produce no tree write back.

const remoteChunkSize = 4 * 1024 * 1024 // a peer with another default

type l1Mount struct {
	h      *Handler
	hctx   *handler.HandlerContext
	cs     store.ContentStore
	li     store.LocationIndex
	dir    string
	prefix string
}

func newL1Mount(t *testing.T) *l1Mount {
	t.Helper()
	dir := t.TempDir()
	cs := store.NewMemoryContentStore()
	li := store.NewMemoryLocationIndex()
	h := NewHandler(nil)
	const prefix = "local/files/rev/"
	if err := h.AddRoot("rev", RootConfigData{Prefix: prefix, FilesystemRoot: dir}, cs, li); err != nil {
		t.Fatal(err)
	}
	hctx := &handler.HandlerContext{Store: cs, LocationIndex: li, HandlerPattern: "local/files"}
	return &l1Mount{h: h, hctx: hctx, cs: cs, li: li, dir: dir, prefix: prefix}
}

// scan runs one watcher pass over the whole root, synchronously: the road a
// rescan, a restart and a debounced flush all take.
func (m *l1Mount) scan(t *testing.T) {
	t.Helper()
	m.h.mu.Lock()
	root := m.h.roots["rev"]
	m.h.mu.Unlock()
	w, err := newWatcher(root, 10, m.cs, m.li, nil, m.h.statCache)
	if err != nil {
		t.Fatal(err)
	}
	defer w.fsw.Close()
	w.initialScan()
}

func (m *l1Mount) bound(t *testing.T, name string) (hash.Hash, entity.Entity) {
	t.Helper()
	fh, ok := m.li.Get(m.prefix + name)
	if !ok {
		t.Fatalf("%s is not bound", name)
	}
	e, ok := m.cs.Get(fh)
	if !ok {
		t.Fatalf("%s binds an entity the store does not hold", name)
	}
	return fh, e
}

func (m *l1Mount) do(t *testing.T, op, name string, params entity.Entity) *handler.Response {
	t.Helper()
	resp, err := m.h.Handle(context.Background(), &handler.Request{Operation: op, Params: params, Context: withResource(m.hctx, m.prefix+name)})
	if err != nil || resp.Status != 200 {
		t.Fatalf("%s %s: %+v %v", op, name, resp, err)
	}
	return resp
}

// recordKeys is the set of members the bound record's CBOR map carries.
func recordKeys(t *testing.T, e entity.Entity) map[string]bool {
	t.Helper()
	var m map[string]any
	if err := ecf.Decode(e.Data, &m); err != nil {
		t.Fatal(err)
	}
	keys := make(map[string]bool, len(m))
	for k := range m {
		keys[k] = true
	}
	return keys
}

// remoteRecord is a record another peer wrote: its own chunk size and its
// writer's declared time, bound here as a merge or a pull would bind it.
func (m *l1Mount) remoteRecord(t *testing.T, name string, body []byte, modifiedAt uint64) (hash.Hash, store.TreeChangeEvent) {
	t.Helper()
	blobEnt, chunks, err := content.BuildBlob(body, chunker.ChunkFastCDC(body, remoteChunkSize), types.ChunkingFastCDC, remoteChunkSize)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range chunks {
		m.cs.Put(c)
	}
	blob, _ := m.cs.Put(blobEnt)
	mt := modifiedAt
	re, err := AppFileData{Content: blob, Size: uint64(len(body)), ModifiedAt: &mt}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	fh, _ := m.cs.Put(re)
	m.li.Set(m.prefix+name, fh)
	return fh, store.TreeChangeEvent{
		Path:       "/" + revTestPeerID + "/" + m.prefix + name,
		PeerID:     revTestPeerID,
		Hash:       fh,
		ChangeType: store.ChangeModified,
		Context:    ownActWrite(t, m.cs, m.li, blob),
	}
}

// TestL1_TheWatcherBindsAnAppFilesFileThatCarriesNothingTheDiskObserved: a
// file that exists only on the disk is bound as app/files/file with content,
// size and the disk's time as the declaration, and no path, no media type
// guessed from ".txt", and no written flag.
//
// Mutation witness: bind FileData from the watcher again and this reds on
// the type and on the path and media_type members.
func TestL1_TheWatcherBindsAnAppFilesFileThatCarriesNothingTheDiskObserved(t *testing.T) {
	m := newL1Mount(t)
	fsPath := filepath.Join(m.dir, "notes.txt")
	if err := os.WriteFile(fsPath, []byte("only on this disk\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(fsPath)
	m.scan(t)

	_, e := m.bound(t, "notes.txt")
	if e.Type != TypeAppFile {
		t.Fatalf("bound record is %q, want %q (L-1)", e.Type, TypeAppFile)
	}
	keys := recordKeys(t, e)
	for k := range keys {
		if k != "content" && k != "size" && k != "modified_at" {
			t.Errorf("bound record carries %q, which is not F-2's (a disk observation or a guess)", k)
		}
	}
	rec, err := AppFileDataFromEntity(e)
	if err != nil {
		t.Fatal(err)
	}
	if rec.ModifiedAt == nil || *rec.ModifiedAt != uint64(info.ModTime().UnixMilli()) {
		t.Errorf("modified_at = %v, want the disk's time at first index", rec.ModifiedAt)
	}
	if rec.Size != uint64(info.Size()) {
		t.Errorf("size = %d, want %d", rec.Size, info.Size())
	}
}

// TestL1_ReadAndWriteReturnLocalFilesFileAndBindAppFilesFile: the result
// keeps v1.5's shape; the binding is the convention's record. A write's
// declared media type is the record's, and an undeclared one is absent.
func TestL1_ReadAndWriteReturnLocalFilesFileAndBindAppFilesFile(t *testing.T) {
	m := newL1Mount(t)
	if err := os.WriteFile(filepath.Join(m.dir, "r.md"), []byte("# read\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if resp := m.do(t, "read", "r.md", entity.Entity{}); resp.Result.Type != TypeFile {
		t.Fatalf("read result is %q, want %q", resp.Result.Type, TypeFile)
	}
	if _, e := m.bound(t, "r.md"); e.Type != TypeAppFile || recordKeys(t, e)["media_type"] {
		t.Fatalf("read bound %q with members %v; want app/files/file with no guessed media_type", e.Type, recordKeys(t, e))
	}

	if resp := m.do(t, "write", "w.bin", makeWriteParams([]byte("undeclared"), false)); resp.Result.Type != TypeFile {
		t.Fatalf("write result is %q, want %q", resp.Result.Type, TypeFile)
	}
	if _, e := m.bound(t, "w.bin"); e.Type != TypeAppFile || recordKeys(t, e)["media_type"] || recordKeys(t, e)["written"] {
		t.Fatalf("write bound %q with members %v", e.Type, recordKeys(t, e))
	}

	mt := "text/x-declared"
	raw, _ := ecf.Encode(WriteRequestData{Bytes: []byte("declared"), MediaType: &mt})
	params, _ := entity.NewEntity(TypeWriteRequest, raw)
	m.do(t, "write", "d.txt", params)
	_, e := m.bound(t, "d.txt")
	rec, err := AppFileDataFromEntity(e)
	if err != nil || rec.MediaType == nil || *rec.MediaType != mt {
		t.Fatalf("declared media type not carried: %+v %v", rec, err)
	}
}

// TestL2_AReverseWrittenFileIsNotReboundByTheWatcher is the bounce itself. A
// record another peer wrote, at its own chunk size and with its writer's
// time, is reverse-written to this disk; the watcher then sees the file,
// and so does a later touch. Neither binds anything: the binding is the
// remote record, byte for byte, so nothing syncs back.
//
// Mutation witness: drop unchangedOnDisk from flush and this reds on the
// first scan, with a record stamped with this disk's time.
func TestL2_AReverseWrittenFileIsNotReboundByTheWatcher(t *testing.T) {
	m := newL1Mount(t)
	events := make(chan store.TreeChangeEvent, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.h.StartReverseWrite(ctx, events, m.cs, m.li, revTestPeerID)

	body := []byte("written on another peer\n")
	want, evt := m.remoteRecord(t, "shared.txt", body, 1_700_000_000_000)
	events <- evt
	fsPath := filepath.Join(m.dir, "shared.txt")
	waitForDisk(t, fsPath, string(body))

	m.scan(t)
	if got, _ := m.bound(t, "shared.txt"); got != want {
		t.Fatalf("the watcher rebound a reverse-written file: %s, want the remote record %s (L-2)", got, want)
	}

	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(fsPath, later, later); err != nil {
		t.Fatal(err)
	}
	m.scan(t)
	if got, _ := m.bound(t, "shared.txt"); got != want {
		t.Fatalf("a touch rebound the file: %s, want %s (L-2)", got, want)
	}
}

// TestL2_ATouchIsNotAWriteAndAnEditIs: the anti-vacuity arm. The same scan
// that leaves a touched file alone binds a new record for changed bytes,
// with the new disk time.
func TestL2_ATouchIsNotAWriteAndAnEditIs(t *testing.T) {
	m := newL1Mount(t)
	fsPath := filepath.Join(m.dir, "f.txt")
	if err := os.WriteFile(fsPath, []byte("one"), 0o644); err != nil {
		t.Fatal(err)
	}
	m.scan(t)
	first, _ := m.bound(t, "f.txt")

	later := time.Now().Add(time.Hour)
	os.Chtimes(fsPath, later, later)
	m.scan(t)
	if got, _ := m.bound(t, "f.txt"); got != first {
		t.Fatal("a touch rebound the path (L-2)")
	}

	if err := os.WriteFile(fsPath, []byte("two"), 0o644); err != nil {
		t.Fatal(err)
	}
	m.scan(t)
	got, e := m.bound(t, "f.txt")
	if got == first {
		t.Fatal("an edit did not rebind the path")
	}
	info, _ := os.Stat(fsPath)
	rec, _ := AppFileDataFromEntity(e)
	if rec.ModifiedAt == nil || *rec.ModifiedAt != uint64(info.ModTime().UnixMilli()) {
		t.Errorf("the edit's record declares %v, want the disk's time of the edit", rec.ModifiedAt)
	}
}

// TestL2_AReadOrASaveOfTheSameBytesKeepsTheRemoteRecord: read and write are
// the other two roads that index a file. Neither rebinds bytes the bound
// record names, even when that record's blob was cut at another chunk size.
func TestL2_AReadOrASaveOfTheSameBytesKeepsTheRemoteRecord(t *testing.T) {
	m := newL1Mount(t)
	body := []byte("same bytes, another chunk size\n")
	if err := os.WriteFile(filepath.Join(m.dir, "k.txt"), body, 0o644); err != nil {
		t.Fatal(err)
	}
	want, _ := m.remoteRecord(t, "k.txt", body, 42)

	m.do(t, "read", "k.txt", entity.Entity{})
	if got, _ := m.bound(t, "k.txt"); got != want {
		t.Fatal("a read of unchanged bytes rebound the path (L-2)")
	}
	m.do(t, "write", "k.txt", makeWriteParams(body, false))
	if got, _ := m.bound(t, "k.txt"); got != want {
		t.Fatal("a save of unchanged bytes rebound the path (L-2)")
	}
	m.do(t, "write", "k.txt", makeWriteParams([]byte("changed"), false))
	if got, _ := m.bound(t, "k.txt"); got == want {
		t.Fatal("a save of changed bytes did not rebind the path")
	}
}

// TestGetRequest_ServesABlobCutAtAnotherChunkSize: after L-2 a path keeps a
// record whose blob another peer cut, so get-request checks the disk under
// that blob's chunking. At the local default it would answer 409 for a file
// whose bytes are exactly the blob's.
func TestGetRequest_ServesABlobCutAtAnotherChunkSize(t *testing.T) {
	m := newL1Mount(t)
	body := []byte("served through the folder\n")
	if err := os.WriteFile(filepath.Join(m.dir, "g.txt"), body, 0o644); err != nil {
		t.Fatal(err)
	}
	m.remoteRecord(t, "g.txt", body, 7)
	_, e := m.bound(t, "g.txt")
	rec, _ := AppFileDataFromEntity(e)
	resp, ed := getRequest(t, m.h, m.hctx, m.prefix+"g.txt", rec.Content, blobChunks(t, m.cs, rec.Content))
	if resp.Status != 200 {
		t.Fatalf("get-request of the bound blob: %d %s", resp.Status, ed.Code)
	}
}

// TestL2_ARecordWhoseBlobIsNotHeldIsNotReboundWhenItsBytesLand: a follower
// binds a merged record before its bytes arrive (F-14). When the byte leg
// then writes those bytes to the disk, the watcher compares them at the local
// default and binds nothing.
//
// Mutation witness: have boundBlob refuse a blob it does not hold and this
// reds; it is the two-peer disk test's bounce, at one peer.
func TestL2_ARecordWhoseBlobIsNotHeldIsNotReboundWhenItsBytesLand(t *testing.T) {
	m := newL1Mount(t)
	body := []byte("bytes that arrive after their record\n")
	blobEnt, _, err := content.BuildBlob(body, chunker.ChunkFastCDC(body, types.DefaultChunkSize), types.ChunkingFastCDC, types.DefaultChunkSize)
	if err != nil {
		t.Fatal(err)
	}
	mt := uint64(99)
	re, _ := AppFileData{Content: blobEnt.ContentHash, Size: uint64(len(body)), ModifiedAt: &mt}.ToEntity()
	want, _ := m.cs.Put(re)
	m.li.Set(m.prefix+"late.txt", want)

	if err := os.WriteFile(filepath.Join(m.dir, "late.txt"), body, 0o644); err != nil {
		t.Fatal(err)
	}
	m.scan(t)
	if got, _ := m.bound(t, "late.txt"); got != want {
		t.Fatal("the bytes a merged record names were rebound when they landed (L-2)")
	}
}
