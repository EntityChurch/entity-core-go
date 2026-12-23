package hostfilesystem

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/ext/content"
)

// HOST-FILESYSTEM §8.5a [MUST], names: bound NFC; not UTF-8 not bound,
// recorded; two disk names normalizing to one are a collision, bound for the
// entry indexed first, neither overwritten nor unbound, the record kept across
// a restart; a name the disk holds in another form is that name, not a new
// file.

const (
	nfcName = "caf\u00e9.txt"  // é as one code point
	nfdName = "cafe\u0301.txt" // e + combining acute
)

func writeDisk(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (m *l1Mount) root(t *testing.T) *RootMapping {
	t.Helper()
	m.h.mu.Lock()
	defer m.h.mu.Unlock()
	return m.h.roots["rev"]
}

// flushEvents runs one flush of the given disk events, as the event loop
// would after its debounce.
func (m *l1Mount) flushEvents(t *testing.T, events map[string]fsEventType) {
	t.Helper()
	w, err := newWatcher(m.root(t), 10, m.cs, m.li, nil, m.h.statCache)
	if err != nil {
		t.Fatal(err)
	}
	defer w.fsw.Close()
	w.mu.Lock()
	for rel, e := range events {
		w.pending[rel] = e
	}
	w.mu.Unlock()
	w.flush()
}

// boundBody is the bytes of the file the tree binds at name.
func (m *l1Mount) boundBody(t *testing.T, name string) string {
	t.Helper()
	_, e := m.bound(t, name)
	blob, ok := fileContent(e)
	if !ok {
		t.Fatalf("%s binds no file", name)
	}
	b, err := content.Reassemble(m.cs, blob)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (m *l1Mount) diskState(t *testing.T) diskStateData {
	t.Helper()
	d, _ := readDiskState(m.cs, m.li, "rev")
	return d
}

func TestNames_ADiskNameInAnotherFormIsBoundNFC(t *testing.T) {
	m := newL1Mount(t)
	writeDisk(t, m.dir, nfdName, "body")
	m.scan(t)
	m.bound(t, nfcName)
	if _, ok := m.li.Get(m.prefix + nfdName); ok {
		t.Fatal("the disk's own bytes are bound as a second name")
	}
	if got := m.boundBody(t, nfcName); got != "body" {
		t.Fatalf("the bound name reads %q, want the disk entry's bytes", got)
	}
}

func TestNames_ANameThatIsNotUTF8IsNotBoundAndIsRecorded(t *testing.T) {
	m := newL1Mount(t)
	bad := "bad\xff.txt"
	writeDisk(t, m.dir, bad, "x")
	writeDisk(t, m.dir, "good.txt", "y")
	m.scan(t)
	m.bound(t, "good.txt") // control
	for _, e := range m.li.List(m.prefix) {
		if bytes.Contains([]byte(e.Path), []byte{0xff}) {
			t.Fatalf("a name that is not UTF-8 is bound: %q", e.Path)
		}
	}
	d := m.diskState(t)
	if len(d.NotUTF8) != 1 || string(d.NotUTF8[0]) != bad {
		t.Fatalf("the disk-state record does not name it: %q", d.NotUTF8)
	}
	// Gone from the disk, gone from the record.
	os.Remove(filepath.Join(m.dir, bad))
	m.flushEvents(t, map[string]fsEventType{bad: fsDeleted})
	if d := m.diskState(t); len(d.NotUTF8) != 0 {
		t.Fatalf("the record keeps a name the disk no longer holds: %q", d.NotUTF8)
	}
}

func TestNames_ACollisionIsBoundForTheFirstAndOverwritesNeither(t *testing.T) {
	m := newL1Mount(t)
	writeDisk(t, m.dir, nfcName, "first")
	m.scan(t)
	writeDisk(t, m.dir, nfdName, "second")
	m.flushEvents(t, map[string]fsEventType{nfdName: fsCreated})

	if got := m.boundBody(t, nfcName); got != "first" {
		t.Fatalf("the name reads %q, want the entry indexed first", got)
	}
	for name, want := range map[string]string{nfcName: "first", nfdName: "second"} {
		b, err := os.ReadFile(filepath.Join(m.dir, name))
		if err != nil || string(b) != want {
			t.Fatalf("the disk's %q holds %q (%v), want %q: a collision overwrites neither", name, b, err, want)
		}
	}
	d := m.diskState(t)
	if len(d.Collisions) != 1 || d.Collisions[0].Name != nfcName || d.Collisions[0].Bound != nfcName ||
		len(d.Collisions[0].Others) != 1 || d.Collisions[0].Others[0] != nfdName {
		t.Fatalf("the disk-state record does not name the collision: %+v", d.Collisions)
	}
	// list answers the name once.
	resp, err := m.h.Handle(context.Background(), &handler.Request{Operation: "list", Context: withResource(m.hctx, m.prefix)})
	if err != nil || resp.Status != 200 {
		t.Fatalf("list: %+v %v", resp, err)
	}
	dir, err := DirectoryDataFromEntity(resp.Result)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, c := range dir.Children {
		if c.Name == nfcName {
			n++
		} else if c.Name == nfdName {
			t.Fatal("list answers the disk's other form")
		}
	}
	if n != 1 {
		t.Fatalf("list answers the name %d times, want once", n)
	}

	// The entry it is bound for goes: the other takes the name.
	os.Remove(filepath.Join(m.dir, nfcName))
	m.flushEvents(t, map[string]fsEventType{nfcName: fsDeleted})
	m.flushEvents(t, map[string]fsEventType{}) // the requeued entry is in the next flush
	w, _ := newWatcher(m.root(t), 10, m.cs, m.li, nil, m.h.statCache)
	w.initialScan()
	w.fsw.Close()
	if got := m.boundBody(t, nfcName); got != "second" {
		t.Fatalf("after the first entry is gone the name reads %q, want the second", got)
	}
	if d := m.diskState(t); len(d.Collisions) != 0 {
		t.Fatalf("the collision is still recorded: %+v", d.Collisions)
	}
}

// The entry the name is bound for is kept across a restart, including when
// it is the one the disk holds under other bytes: in memory the watcher
// forgets which entry bound first, and the record is what remembers.
func TestNames_ACollisionKeepsItsEntryAcrossARestart(t *testing.T) {
	m := newL1Mount(t)
	writeDisk(t, m.dir, nfdName, "first")
	m.scan(t)
	writeDisk(t, m.dir, nfcName, "second")
	m.flushEvents(t, map[string]fsEventType{nfcName: fsCreated})
	if got := m.boundBody(t, nfcName); got != "first" {
		t.Fatalf("rig: the name reads %q, want the entry indexed first", got)
	}

	// Restart: a fresh handler over the same store, index and directory.
	h := testHandler(nil)
	if err := h.AddRoot("rev", RootConfigData{FilesystemRoot: m.dir}, m.cs, m.li); err != nil {
		t.Fatal(err)
	}
	m2 := &l1Mount{h: h, hctx: granted(t, h, &handler.HandlerContext{Store: m.cs, LocationIndex: m.li, HandlerPattern: "host/filesystem"}),
		cs: m.cs, li: m.li, dir: m.dir, prefix: m.prefix}
	filesOwnGrant(t, h, m.cs, m.li)
	restoreNames(m.cs, m.li, m2.root(t))
	m2.scan(t)
	if got := m2.boundBody(t, nfcName); got != "first" {
		t.Fatalf("after a restart the name reads %q, want the entry it was bound for", got)
	}
}

func TestNames_AWriteToTheBoundNameWritesTheDiskEntryHoldingIt(t *testing.T) {
	m := newL1Mount(t)
	writeDisk(t, m.dir, nfdName, "old")
	m.scan(t)
	m.do(t, "write", nfcName, makeWriteParams([]byte("new"), false))
	entries, err := os.ReadDir(m.dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		if !isModeProbe(e.Name()) {
			names = append(names, e.Name())
		}
	}
	if len(names) != 1 || names[0] != nfdName {
		t.Fatalf("the disk holds %q, want only the entry the name was bound from", names)
	}
	if b, _ := os.ReadFile(filepath.Join(m.dir, nfdName)); string(b) != "new" {
		t.Fatalf("the disk entry holds %q, want the write's bytes", b)
	}
}

func TestNames_ARequestNamingAPathNotNFCIsRefused(t *testing.T) {
	m := newL1Mount(t)
	writeDisk(t, m.dir, nfdName, "body")
	m.scan(t)
	for _, op := range []string{"read", "list", "delete"} {
		resource := m.prefix + nfdName
		if op == "list" {
			resource = m.prefix + "cafe\u0301/"
		}
		resp, err := m.h.Handle(context.Background(), &handler.Request{Operation: op, Context: withResource(m.hctx, resource)})
		if err != nil {
			t.Fatal(err)
		}
		if resp.Status != 400 || errCode(resp) != "malformed_resource" {
			t.Fatalf("%s of a path not NFC: %d %q, want 400 malformed_resource", op, resp.Status, errCode(resp))
		}
	}
	if _, err := os.Stat(filepath.Join(m.dir, nfdName)); err != nil {
		t.Fatal("the refused delete removed the file")
	}
}
