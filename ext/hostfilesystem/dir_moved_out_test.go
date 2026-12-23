package hostfilesystem

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A directory moved out of a watched root in one rename names no file
// beneath it: inotify reports the directory alone. Found by disk-sync's bulk
// mode (2026-12-20): go unbound only the directory's own path, so every file
// beneath stayed bound, and a sync carried files no disk held. A deleted path
// with bindings beneath it now runs the rescan, whose reconcile unbinds what
// this peer saw and is gone (A11-1) and holds a mass unbind (Am. 7 18.2).
// Mutation: no rescan on a deleted path with bindings beneath (flush's
// subtreeGone never set) → the moved arm red, the files still bound.

// movedOutRig starts a watcher's event loop over a fresh root holding files.
func movedOutRig(t *testing.T, files ...string) (*watcher, string, func(string) bool) {
	t.Helper()
	h, hctx, dir, w := rescanRig(t, files...)
	_ = h
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	w.Start(ctx)
	return w, dir, func(rel string) bool { return boundAt(hctx, rel) }
}

func waitFor(t *testing.T, cond func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(25 * time.Millisecond)
	}
	return false
}

func TestWatcher_ADirectoryMovedOutOfTheRootIsUnbound(t *testing.T) {
	_, dir, bound := movedOutRig(t, "keep/a.txt", "keep/b.txt", "keep/c.txt", "gone/x.txt", "gone/deep/y.txt")
	out := t.TempDir()
	if err := os.Rename(filepath.Join(dir, "gone"), filepath.Join(out, "gone")); err != nil {
		t.Fatal(err)
	}
	if !waitFor(t, func() bool { return !bound("gone/x.txt") && !bound("gone/deep/y.txt") }) {
		t.Fatalf("a directory moved out of the root left its files bound: gone/x.txt %v, gone/deep/y.txt %v", bound("gone/x.txt"), bound("gone/deep/y.txt"))
	}
	for _, rel := range []string{"keep/a.txt", "keep/b.txt", "keep/c.txt"} {
		if !bound(rel) {
			t.Errorf("%s was unbound with the directory that left", rel)
		}
	}
}

// A directory renamed within the root: the new name is bound, and the old
// paths, which no disk holds, are not.
func TestWatcher_ADirectoryRenamedWithinTheRootLeavesNoOldPath(t *testing.T) {
	_, dir, bound := movedOutRig(t, "keep/a.txt", "keep/b.txt", "keep/c.txt", "old/x.txt")
	if err := os.Rename(filepath.Join(dir, "old"), filepath.Join(dir, "new")); err != nil {
		t.Fatal(err)
	}
	if !waitFor(t, func() bool { return bound("new/x.txt") && !bound("old/x.txt") }) {
		t.Fatalf("after renaming old/ to new/: new/x.txt %v, old/x.txt %v; want only the new path", bound("new/x.txt"), bound("old/x.txt"))
	}
}

// Control, Am. 7 18.2: a directory holding most of the root moved out is a
// mass unbind, and waits for the owner.
func TestWatcher_ADirectoryHoldingMostOfTheRootMovedOutIsHeld(t *testing.T) {
	w, dir, bound := movedOutRig(t, "a.txt", "big/1.txt", "big/2.txt", "big/3.txt")
	if err := os.Rename(filepath.Join(dir, "big"), filepath.Join(t.TempDir(), "big")); err != nil {
		t.Fatal(err)
	}
	if !waitFor(t, func() bool {
		return watcherState(w.cs, w.li, w.root.Name).Status == "held"
	}) {
		t.Fatalf("3 of 4 files moved out: status %q, want held", watcherState(w.cs, w.li, w.root.Name).Status)
	}
	if !bound("big/1.txt") || !bound("a.txt") {
		t.Error("a held mass unbind unbound a file")
	}
}
