package hostfilesystem

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
)

// HFS-18 (HOST-FILESYSTEM Am. 7 18.3): a deletion that arrives from the tree
// never unlinks. When the disk holds what was deleted, the file leaves its
// path and its bytes are kept in the root's trash. When the disk changed
// since (a local edit that raced the deletion), or the deleted entity cannot
// be read, the file stays where it is. The trash is the peer's own state: no
// listing or read reaches it. Mutations: os.Remove in place of the move → the
// trash arm red; drop the content comparison → the raced-edit arm red; read
// an unresolvable previous as "matches" → the unreadable arm red.

func deleteEvent(treePath string, previous hash.Hash) store.TreeChangeEvent {
	return store.TreeChangeEvent{
		Path:         "/" + revTestPeerID + "/" + treePath,
		PeerID:       revTestPeerID,
		PreviousHash: previous,
		ChangeType:   store.ChangeDeleted,
	}
}

func trashHolds(t *testing.T, root, rel, body string) bool {
	t.Helper()
	entries, _ := os.ReadDir(filepath.Join(root, RecoveryDirName))
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(root, RecoveryDirName, e.Name(), rel))
		if err == nil && string(b) == body {
			return true
		}
	}
	return false
}

func reverseRig(t *testing.T) (string, store.ContentStore, store.LocationIndex, *Handler, chan store.TreeChangeEvent) {
	t.Helper()
	dir := t.TempDir()
	cs := store.NewMemoryContentStore()
	li := store.NewMemoryLocationIndex()
	h := testHandler(nil)
	if err := h.AddRoot("rev", RootConfigData{FilesystemRoot: dir}, cs, li); err != nil {
		t.Fatalf("AddRoot: %v", err)
	}
	events := make(chan store.TreeChangeEvent, 16)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	h.StartReverseWrite(ctx, events, cs, li, revTestPeerID)
	return dir, cs, li, h, events
}

func waitGone(fsPath string) bool {
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Lstat(fsPath); os.IsNotExist(err) {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

func TestHFS18_ARemoteDeletionMovesTheFileToTheTrash(t *testing.T) {
	dir, cs, li, _, events := reverseRig(t)
	const treePath = "host/filesystem/rev/notes/a.txt"
	fsPath := filepath.Join(dir, "notes", "a.txt")
	staged := stageFile(t, cs, li, treePath, []byte("keep me"))
	events <- staged
	waitForDisk(t, fsPath, "keep me")
	events <- deleteEvent(treePath, staged.Hash)
	if !waitGone(fsPath) {
		t.Fatal("the file is still at its path after a deletion the disk matched")
	}
	if !trashHolds(t, dir, filepath.Join("notes", "a.txt"), "keep me") {
		t.Error("the deleted file's bytes are not in the root's trash: a remote deletion unlinked it")
	}
}

func TestHFS18_ALocalChangeThatRacedTheDeletionIsKept(t *testing.T) {
	dir, cs, li, _, events := reverseRig(t)
	const treePath = "host/filesystem/rev/b.txt"
	fsPath := filepath.Join(dir, "b.txt")
	staged := stageFile(t, cs, li, treePath, []byte("bound"))
	events <- staged
	waitForDisk(t, fsPath, "bound")
	if err := os.WriteFile(fsPath, []byte("edited since"), 0o644); err != nil {
		t.Fatal(err)
	}
	events <- deleteEvent(treePath, staged.Hash)
	time.Sleep(300 * time.Millisecond)
	if b, err := os.ReadFile(fsPath); err != nil || string(b) != "edited since" {
		t.Fatalf("a file changed since it was bound was not left in place: %q %v", b, err)
	}
	if trashHolds(t, dir, "b.txt", "edited since") {
		t.Error("a raced local edit went to the trash; it is kept in place")
	}
}

func TestHFS18_ADeletionWhoseEntityCannotBeReadKeepsTheFile(t *testing.T) {
	dir, cs, li, _, events := reverseRig(t)
	const treePath = "host/filesystem/rev/c.txt"
	fsPath := filepath.Join(dir, "c.txt")
	events <- stageFile(t, cs, li, treePath, []byte("c"))
	waitForDisk(t, fsPath, "c")
	events <- deleteEvent(treePath, hash.Hash{Digest: [64]byte{0x42}})
	events <- deleteEvent(treePath, hash.Hash{})
	time.Sleep(300 * time.Millisecond)
	if _, err := os.Stat(fsPath); err != nil {
		t.Fatalf("a deletion naming no readable entity removed the file: %v", err)
	}
}

func TestHFS18_TheTrashIsNotServed(t *testing.T) {
	dir, cs, li, h, events := reverseRig(t)
	const treePath = "host/filesystem/rev/d.txt"
	staged := stageFile(t, cs, li, treePath, []byte("d"))
	events <- staged
	waitForDisk(t, filepath.Join(dir, "d.txt"), "d")
	events <- deleteEvent(treePath, staged.Hash)
	if !waitGone(filepath.Join(dir, "d.txt")) {
		t.Fatal("not trashed")
	}
	h.mu.Lock()
	root := h.roots["rev"]
	h.mu.Unlock()
	if !root.excludedEntry(filepath.Join(dir, EntityDirName), reservedLeaf) {
		t.Error("the trash is listed and walked: it is the peer's own state")
	}
	if _, _, err := resolveFSPath(root, revTestPeerID, "host/filesystem/rev/"+filepath.ToSlash(RecoveryDirName)+"/x"); err == nil {
		t.Error("a path into the trash resolved: no root serves it")
	}
}

// hidingStore answers Get for every hash but the one hidden: content this
// peer once held and can no longer read.
type hidingStore struct {
	store.ContentStore
	mu     sync.Mutex
	hidden hash.Hash
}

func (s *hidingStore) hide(h hash.Hash) { s.mu.Lock(); s.hidden = h; s.mu.Unlock() }

func (s *hidingStore) Get(h hash.Hash) (entity.Entity, bool) {
	s.mu.Lock()
	hid := !s.hidden.IsZero() && h == s.hidden
	s.mu.Unlock()
	if hid {
		return entity.Entity{}, false
	}
	return s.ContentStore.Get(h)
}

// HFS-19 (Am. 8 19.2): a deletion this peer cannot compare keeps the file,
// in all three ways a comparison fails to happen: no previous_hash, an
// entity this peer does not hold, and an entity held whose content cannot
// be read. HFS-18's unreadable row drives the first two; this one adds the
// third, the one a held entity hides. Mutation: read an unreadable blob as
// a match in diskHoldsDeleted → the third arm red.
func TestHFS19_ADeletionThisPeerCannotCompareKeepsTheFile(t *testing.T) {
	dir := t.TempDir()
	cs := &hidingStore{ContentStore: store.NewMemoryContentStore()}
	li := store.NewMemoryLocationIndex()
	h := testHandler(nil)
	if err := h.AddRoot("rev", RootConfigData{FilesystemRoot: dir}, cs, li); err != nil {
		t.Fatal(err)
	}
	events := make(chan store.TreeChangeEvent, 16)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	h.StartReverseWrite(ctx, events, cs, li, revTestPeerID)

	const treePath = "host/filesystem/rev/e.txt"
	fsPath := filepath.Join(dir, "e.txt")
	staged := stageFile(t, cs, li, treePath, []byte("e"))
	events <- staged
	waitForDisk(t, fsPath, "e")
	fe, _ := cs.Get(staged.Hash)
	be, ok := readEntry(fe)
	if !ok || be.content.IsZero() {
		t.Fatal("setup: the staged file entity names no blob")
	}
	cs.hide(be.content)
	for name, previous := range map[string]hash.Hash{
		"no previous_hash":              {},
		"an entity not held":            {Digest: [64]byte{0x19}},
		"a held entity, content unread": staged.Hash,
	} {
		events <- deleteEvent(treePath, previous)
		time.Sleep(200 * time.Millisecond)
		if b, err := os.ReadFile(fsPath); err != nil || string(b) != "e" {
			t.Fatalf("HFS-19 (%s): the file left its path: %q %v", name, b, err)
		}
	}
	if trashHolds(t, dir, "e.txt", "e") {
		t.Error("HFS-19: a deletion this peer could not compare moved the file to the trash")
	}
}

// A directory a reverse delete leaves empty, which the tree no longer holds,
// is removed with the file; one the tree still holds a path under is kept.
// Mutation: no pruneEmptyParents → the emptied arm red.
func TestHFS18_ADirectoryLeftEmptyByARemoteDeletionGoesWithIt(t *testing.T) {
	dir, cs, li, _, events := reverseRig(t)
	put := func(rel, body string) store.TreeChangeEvent {
		ev := stageFile(t, cs, li, "host/filesystem/rev/"+rel, []byte(body))
		events <- ev
		waitForDisk(t, filepath.Join(dir, filepath.FromSlash(rel)), body)
		return ev
	}
	del := func(rel string, ev store.TreeChangeEvent) {
		if _, _, err := li.Remove("host/filesystem/rev/" + rel); err != nil {
			t.Fatal(err)
		}
		events <- deleteEvent("host/filesystem/rev/"+rel, ev.Hash)
		if !waitGone(filepath.Join(dir, filepath.FromSlash(rel))) {
			t.Fatalf("%s not trashed", rel)
		}
	}
	only := put("gone/deep/a.txt", "a")
	kept := put("kept/b.txt", "b")
	_ = put("kept/c.txt", "c")
	del("gone/deep/a.txt", only)
	if !waitGone(filepath.Join(dir, "gone")) {
		t.Error("the directories a remote deletion left empty stayed on the disk")
	}
	del("kept/b.txt", kept)
	if _, err := os.Stat(filepath.Join(dir, "kept")); err != nil {
		t.Error("a directory still holding a bound file was removed")
	}
}
