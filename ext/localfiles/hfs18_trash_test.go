package localfiles

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
)

// HFS-18 ported (HOST-FILESYSTEM Am. 7 18.3; arch -14-g G-14g-4): the frozen
// copy workbench-go runs is the receiving side of the same defect. A deletion that arrives from the tree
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
	entries, _ := os.ReadDir(filepath.Join(root, TrashDirName))
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(root, TrashDirName, e.Name(), rel))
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
	if err := h.AddRoot("rev", RootConfigData{Prefix: "local/files/rev/", FilesystemRoot: dir}, cs, li); err != nil {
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
	const treePath = "local/files/rev/notes/a.txt"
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
	const treePath = "local/files/rev/b.txt"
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
	const treePath = "local/files/rev/c.txt"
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
	const treePath = "local/files/rev/d.txt"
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
	if !root.ownStateEntry(dir, TrashDirName) {
		t.Error("the trash is listed and walked: it is the peer's own state")
	}
	if _, _, err := resolveFSPath(root, revTestPeerID, "local/files/rev/"+TrashDirName+"/x"); err == nil {
		t.Error("a path into the trash resolved: no root serves it")
	}
}
