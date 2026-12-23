package hostfilesystem

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.entitychurch.org/entity-core-go/core/handler"
)

// HFS-25 (EXTENSION-HOST-FILESYSTEM Am. 13 A13-1): a root whose directory
// holds, put there on the disk and never by this peer, a file under
// .host-filesystem/trash/ and one under sub/.host-filesystem/, beside a.txt.
// After the root is configured and enumerated, and after a rescan, only a.txt
// is bound; list of the root and of sub/ names neither reserved path and total
// counts neither; read of each answers 403 path_traversal_rejected. A tree put
// under .host-filesystem/ writes nothing to the disk, and a file a reverse
// delete moves lands under .host-filesystem/trash/.
//
// Mutations, each run by hand and red: only the reserved directory at the
// root's top excluded (isReserved and excludedEntry matching the first segment
// only) → the nested arm red; only a trash this handler wrote excluded (the
// reserved name refused only where moveToTrash made it this process) → the
// planted arm red.
func TestHFS25_NoHostServesTheReservedDirectoryAtAnyDepth(t *testing.T) {
	h, hctx, dir := newTestHandler(t)
	planted := []string{
		".host-filesystem/trash/1700000000000-0badc0de/old.txt", // the planted arm
		"sub/.host-filesystem/x.txt",                            // the nested arm
	}
	for _, rel := range append([]string{"a.txt"}, planted...) {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(rel), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	h.mu.Lock()
	root := h.roots["test"]
	h.mu.Unlock()
	w, err := newWatcher(root, 10, hctx.Store, hctx.LocationIndex, nil, h.statCache)
	if err != nil {
		t.Fatal(err)
	}
	w.owner = h
	t.Cleanup(w.Stop)

	onlyA := func(when string) {
		t.Helper()
		var bound []string
		for _, e := range hctx.LocationIndex.List(RootPrefix("test")) {
			rel := e.Path[strings.Index(e.Path, RootPrefix("test"))+len(RootPrefix("test")):]
			if strings.Contains("/"+rel+"/", "/"+ReservedDirName+"/") {
				t.Errorf("HFS-25 %s: %s is bound: no host serves %s at any depth", when, rel, ReservedDirName)
			}
			bound = append(bound, rel)
		}
		if !boundAt(hctx, "a.txt") {
			t.Errorf("HFS-25 %s: a.txt is not bound (bound: %v)", when, bound)
		}
	}
	w.initialScan()
	onlyA("after the enumeration")
	w.rescan()
	onlyA("after the rescan")

	list := func(tree string) DirectoryData {
		t.Helper()
		resp, err := h.Handle(context.Background(), &handler.Request{Operation: "list", Context: withResource(hctx, tree)})
		if err != nil || resp.Status != 200 {
			t.Fatalf("HFS-25: list %s: %+v %v", tree, resp, err)
		}
		d, err := DirectoryDataFromEntity(resp.Result)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	for tree, want := range map[string]int{RootPrefix("test"): 2, RootPrefix("test") + "sub": 0} {
		d := list(tree)
		for _, c := range d.Children {
			if c.Name == ReservedDirName {
				t.Errorf("HFS-25: list of %s names %s", tree, ReservedDirName)
			}
		}
		if len(d.Children) != want {
			t.Errorf("HFS-25: list of %s answers %d children, want %d (a.txt and sub/ at the top; nothing in sub/)", tree, len(d.Children), want)
		}
		if d.Total != nil && *d.Total != uint64(want) {
			t.Errorf("HFS-25: list of %s totals %d, want %d", tree, *d.Total, want)
		}
	}

	for _, rel := range planted {
		resp, err := h.Handle(context.Background(), &handler.Request{Operation: "read", Context: withResource(hctx, RootPrefix("test")+rel)})
		if err != nil {
			t.Fatal(err)
		}
		if code := errCode(resp); resp.Status != 403 || code != "path_traversal_rejected" {
			t.Errorf("HFS-25: read of %s answers %d %q, want 403 path_traversal_rejected", rel, resp.Status, code)
		}
	}
}

// HFS-25's reverse-write arms: a tree put under .host-filesystem/, at the top
// and nested, writes nothing to the disk, while a put beside it does; and the
// file a reverse delete moves lands under .host-filesystem/trash/.
func TestHFS25_TheReverseWriteNeverWritesTheReservedDirectory(t *testing.T) {
	dir, cs, li, _, events := reverseRig(t)
	for _, rel := range []string{".host-filesystem/z.txt", "sub/.host-filesystem/z.txt"} {
		events <- stageFile(t, cs, li, "host/filesystem/rev/"+rel, []byte("z"))
	}
	const ctrl = "host/filesystem/rev/c.txt"
	staged := stageFile(t, cs, li, ctrl, []byte("c"))
	events <- staged
	waitForDisk(t, filepath.Join(dir, "c.txt"), "c") // the loop ran past both puts
	for _, rel := range []string{".host-filesystem/z.txt", "sub/.host-filesystem/z.txt"} {
		if _, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(rel))); !os.IsNotExist(err) {
			t.Errorf("HFS-25: a tree put at %s reached the disk", rel)
		}
	}
	events <- deleteEvent(ctrl, staged.Hash)
	if !waitGone(filepath.Join(dir, "c.txt")) {
		t.Fatal("HFS-25: the reverse delete left c.txt")
	}
	if !trashHolds(t, dir, "c.txt", "c") {
		t.Errorf("HFS-25: c.txt is not under %s", TrashDirName)
	}
}

// A root that holds go's pre-A13-1 trash has it moved into the reserved
// directory when it is mounted, and the legacy name is never served
// meanwhile. A read-only root is never written: it keeps the legacy trash,
// still refused.
func TestHFS25_ALegacyTrashMovesIntoTheReservedDirectory(t *testing.T) {
	for _, readOnly := range []bool{false, true} {
		dir := t.TempDir()
		old := filepath.Join(dir, legacyTrashDirName, "1700000000000-0badc0de", "gone.txt")
		if err := os.MkdirAll(filepath.Dir(old), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(old, []byte("gone"), 0o644); err != nil {
			t.Fatal(err)
		}
		_, cs, li, _, _ := reverseRig(t)
		h := testHandler(nil)
		if err := h.AddRoot("mig", RootConfigData{FilesystemRoot: dir, ReadOnly: readOnly}, cs, li); err != nil {
			t.Fatal(err)
		}
		h.mu.Lock()
		root := h.roots["mig"]
		h.mu.Unlock()
		if !root.excludedEntry(dir, legacyTrashDirName) {
			t.Errorf("read-only %v: the legacy trash is listed", readOnly)
		}
		_, err := os.Lstat(old)
		if readOnly {
			if err != nil {
				t.Error("a read-only root's legacy trash was moved: a read-only root is never written")
			}
			continue
		}
		if !os.IsNotExist(err) {
			t.Error("the legacy trash was not moved")
		}
		if !trashHolds(t, dir, "gone.txt", "gone") {
			t.Errorf("the legacy trash's file is not under %s", TrashDirName)
		}
		if _, err := os.Lstat(filepath.Join(dir, legacyTrashDirName)); !os.IsNotExist(err) {
			t.Error("the emptied legacy trash directory is left")
		}
	}
}
