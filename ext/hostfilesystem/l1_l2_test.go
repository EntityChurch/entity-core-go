package hostfilesystem

import (
	"context"
	"os"
	"path/filepath"
	"strings"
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
// F-2 and F-3 as FILES Amendment 14 amends them: the entry bound at a mount's
// path is a file-bundle entry and carries nothing a disk observed, and an
// entry the path already binds is not a write. Together they are what keeps a folder followed between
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
	modes  *modeProbe // nil: the process's probe
}

func newL1Mount(t *testing.T) *l1Mount {
	t.Helper()
	return newL1MountAt(t, "host/filesystem/rev/")
}

// newL1MountAt mounts a fresh directory at prefix, host/filesystem/{root}/.
//
// A person's folder (files/{id}/) was a prefix a root could take under
// local/files, and APP-CONVENTION-FILES Am. 14's declarations beside an entry
// are reachable only there. A root is at host/filesystem/{root}/ and nowhere
// else (HOST-FILESYSTEM proposal Am. 4 §15.1; F-7's mount row withdrawn by
// FILES Am. 19). A folder and a root are linked by a caller keeping the two
// prefixes the same (§15.2), by a mechanism DRAFT 2 has not chosen (§15.3).
// These tests are held, named, until that mechanism exists: Am. 14's arm is
// the named hole arch -13-k §1 keeps open.
func newL1MountAt(t *testing.T, prefix string) *l1Mount {
	t.Helper()
	name, ok := strings.CutPrefix(prefix, "host/filesystem/")
	if !ok {
		t.Skipf("a root mounted at a person's folder (%s) is not a root: a root is at host/filesystem/{root}/ only (HOST-FILESYSTEM proposal Am. 4 §15.1); held until §15.3's link exists", prefix)
	}
	name = strings.TrimSuffix(name, "/")
	dir := t.TempDir()
	cs := store.NewMemoryContentStore()
	li := store.NewMemoryLocationIndex()
	h := testHandler(nil)
	if err := h.AddRoot(name, RootConfigData{FilesystemRoot: dir}, cs, li); err != nil {
		t.Fatal(err)
	}
	hctx := granted(t, h, &handler.HandlerContext{Store: cs, LocationIndex: li, HandlerPattern: "host/filesystem"})
	filesOwnGrant(t, h, cs, li)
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
	if m.modes != nil {
		w.modes = m.modes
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
	_ = modifiedAt // the writer's time travels beside the entry (A14-2), not in it
	re, err := BundleFileData{Content: blob}.ToEntity()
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

// TestA14_TheWatcherBindsAFileEntryThatCarriesNothingTheDiskObserved: a
// file that exists only on the disk is bound as an app/file-bundle/file whose
// only member is its content (FILES A14-1): no size, no time, no path, no
// media type guessed from ".txt", no written flag, and no executable member
// for a file whose owner-execute bit is clear.
//
// Mutation witness: bind AppFileData from the producer again and this reds on
// the type and on the size and modified_at members.
func TestA14_TheWatcherBindsAFileEntryThatCarriesNothingTheDiskObserved(t *testing.T) {
	m := newL1Mount(t)
	fsPath := filepath.Join(m.dir, "notes.txt")
	if err := os.WriteFile(fsPath, []byte("only on this disk\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m.scan(t)

	_, e := m.bound(t, "notes.txt")
	if e.Type != TypeBundleFile {
		t.Fatalf("bound record is %q, want %q (A14-1)", e.Type, TypeBundleFile)
	}
	if keys := recordKeys(t, e); len(keys) != 1 || !keys["content"] {
		t.Errorf("bound entry carries %v, want content alone", keys)
	}
	d, err := BundleFileDataFromEntity(e)
	if err != nil {
		t.Fatal(err)
	}
	canon, _, _ := content.BuildCanonical([]byte("only on this disk\n"))
	if d.Content != canon.ContentHash {
		t.Errorf("content = %s, want the canonical blob %s (W6)", d.Content, canon.ContentHash)
	}
}

// TestA14_ReadAndWriteReturnLocalFilesFileAndBindAnEntry: the result keeps
// v1.5's shape; the binding is a file-bundle entry, and no declaration of
// either kind lands in it.
func TestA14_ReadAndWriteReturnLocalFilesFileAndBindAnEntry(t *testing.T) {
	m := newL1Mount(t)
	if err := os.WriteFile(filepath.Join(m.dir, "r.md"), []byte("# read\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if resp := m.do(t, "read", "r.md", entity.Entity{}); resp.Result.Type != TypeFile {
		t.Fatalf("read result is %q, want %q", resp.Result.Type, TypeFile)
	}
	if _, e := m.bound(t, "r.md"); e.Type != TypeBundleFile || len(recordKeys(t, e)) != 1 {
		t.Fatalf("read bound %q with members %v; want a file entry with content alone", e.Type, recordKeys(t, e))
	}

	if resp := m.do(t, "write", "w.bin", makeWriteParams([]byte("undeclared"), false)); resp.Result.Type != TypeFile {
		t.Fatalf("write result is %q, want %q", resp.Result.Type, TypeFile)
	}
	mt := "text/x-declared"
	raw, _ := ecf.Encode(WriteRequestData{Bytes: []byte("declared"), MediaType: &mt})
	params, _ := entity.NewEntity(TypeWriteRequest, raw)
	if resp := m.do(t, "write", "d.txt", params); resp.Result.Type != TypeFile {
		t.Fatalf("write result is %q, want %q", resp.Result.Type, TypeFile)
	}
	for _, name := range []string{"w.bin", "d.txt"} {
		if _, e := m.bound(t, name); e.Type != TypeBundleFile || len(recordKeys(t, e)) != 1 {
			t.Fatalf("write bound %q with members %v at %s", e.Type, recordKeys(t, e), name)
		}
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
	if e.Type != TypeBundleFile {
		t.Errorf("the edit bound %q, want %q", e.Type, TypeBundleFile)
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
	bh, _ := fileContent(e)
	resp, ed := getRequest(t, m.h, m.hctx, m.prefix+"g.txt", bh, blobChunks(t, m.cs, bh))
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
	blobEnt, _, err := content.BuildCanonical(body)
	if err != nil {
		t.Fatal(err)
	}
	re, _ := BundleFileData{Content: blobEnt.ContentHash}.ToEntity()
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
