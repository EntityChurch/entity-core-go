package hostfilesystem

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.entitychurch.org/entity-core-go/core/handler"
)

// HFS-25 (EXTENSION-HOST-FILESYSTEM Am. 13 A13-1, the reserved directory
// under .entity/ as go proposes it): a root whose directory holds, put there
// on the disk and never by this peer, a file under
// .entity/host-filesystem/recovery/ and one under sub/.entity/host-filesystem/,
// beside a.txt and a project's own .entity/build.toml. After the root is
// configured and enumerated, and after a rescan, a.txt and .entity/build.toml
// are bound and nothing reserved is; list of the root's .entity/ and of
// sub/.entity/ names neither reserved directory; read of each reserved file
// answers 403 path_traversal_rejected. A tree put under .entity/host-filesystem/
// writes nothing to the disk, and a file a reverse delete moves lands under
// .entity/host-filesystem/recovery/.
//
// Mutations, each run by hand and red: only the reserved directory at the
// root's top excluded (isReserved and excludedEntry matching the first segment
// only) → the nested arm red; only a trash this handler wrote excluded (the
// reserved name refused only where moveToTrash made it this process) → the
// planted arm red.
func TestHFS25_NoHostServesTheReservedDirectoryAtAnyDepth(t *testing.T) {
	h, hctx, dir := newTestHandler(t)
	planted := []string{
		".entity/host-filesystem/recovery/1700000000000-0badc0de/old.txt", // the planted arm
		"sub/.entity/host-filesystem/x.txt",                               // the nested arm
	}
	for _, rel := range append([]string{"a.txt", ".entity/build.toml"}, planted...) {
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
			if strings.Contains("/"+rel+"/", "/"+filepath.ToSlash(ReservedDirName)+"/") {
				t.Errorf("HFS-25 %s: %s is bound: no host serves %s at any depth", when, rel, ReservedDirName)
			}
			bound = append(bound, rel)
		}
		for _, want := range []string{"a.txt", ".entity/build.toml"} {
			if !boundAt(hctx, want) {
				t.Errorf("HFS-25 %s: %s is not bound (bound: %v)", when, want, bound)
			}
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
	for tree, want := range map[string]int{RootPrefix("test") + ".entity": 1, RootPrefix("test") + "sub/.entity": 0} {
		d := list(tree)
		for _, c := range d.Children {
			if c.Name == reservedLeaf {
				t.Errorf("HFS-25: list of %s names %s", tree, reservedLeaf)
			}
		}
		if len(d.Children) != want {
			t.Errorf("HFS-25: list of %s answers %d children, want %d (build.toml in .entity/; nothing in sub/.entity/)", tree, len(d.Children), want)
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

// HFS-25's reverse-write arms: a tree put under .entity/host-filesystem/, at
// the top and nested, writes nothing to the disk, while a put beside it does;
// and the file a reverse delete moves lands under
// .entity/host-filesystem/recovery/.
func TestHFS25_TheReverseWriteNeverWritesTheReservedDirectory(t *testing.T) {
	dir, cs, li, _, events := reverseRig(t)
	for _, rel := range []string{".entity/host-filesystem/z.txt", "sub/.entity/host-filesystem/z.txt"} {
		events <- stageFile(t, cs, li, "host/filesystem/rev/"+rel, []byte("z"))
	}
	const ctrl = "host/filesystem/rev/c.txt"
	staged := stageFile(t, cs, li, ctrl, []byte("c"))
	events <- staged
	waitForDisk(t, filepath.Join(dir, "c.txt"), "c") // the loop ran past both puts
	for _, rel := range []string{".entity/host-filesystem/z.txt", "sub/.entity/host-filesystem/z.txt"} {
		if _, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(rel))); !os.IsNotExist(err) {
			t.Errorf("HFS-25: a tree put at %s reached the disk", rel)
		}
	}
	events <- deleteEvent(ctrl, staged.Hash)
	if !waitGone(filepath.Join(dir, "c.txt")) {
		t.Fatal("HFS-25: the reverse delete left c.txt")
	}
	if !trashHolds(t, dir, "c.txt", "c") {
		t.Errorf("HFS-25: c.txt is not under %s", RecoveryDirName)
	}
}

// A root that holds one of go's older trashes, .entity-trash/ or
// .host-filesystem/trash/, has it moved into the recovery directory when it
// is mounted, and the old name is never served meanwhile. A read-only root is
// never written: it keeps the old trash, still refused.
func TestHFS25_AnOldTrashMovesIntoTheRecoveryDirectory(t *testing.T) {
	for _, old := range legacyRecoveryDirs {
		for _, readOnly := range []bool{false, true} {
			dir := t.TempDir()
			file := filepath.Join(dir, old, "1700000000000-0badc0de", "gone.txt")
			if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, []byte("gone"), 0o644); err != nil {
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
			top := strings.Split(old, string(filepath.Separator))[0]
			if !root.excludedEntry(dir, top) {
				t.Errorf("%s, read-only %v: the old trash is listed", old, readOnly)
			}
			_, err := os.Lstat(file)
			if readOnly {
				if err != nil {
					t.Errorf("%s: a read-only root's old trash was moved: a read-only root is never written", old)
				}
				continue
			}
			if !os.IsNotExist(err) {
				t.Errorf("%s: the old trash was not moved", old)
			}
			if !trashHolds(t, dir, "gone.txt", "gone") {
				t.Errorf("%s: its file is not under %s", old, RecoveryDirName)
			}
			if _, err := os.Lstat(filepath.Join(dir, top)); !os.IsNotExist(err) {
				t.Errorf("%s: the emptied old directory is left", old)
			}
		}
	}
}
