package hostfilesystem

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// HFS-27 (EXTENSION-HOST-FILESYSTEM Am. 14 A14-3): one event for a directory
// is not evidence for each file under it. A directory moved out of a watched
// root in one rename names no file beneath it: inotify reports the directory
// alone. Found by disk-sync's bulk mode (2026-12-20): go unbound only the
// directory's own path, so every file beneath stayed bound, and a sync
// carried files no disk held. A deleted path with bindings beneath it now
// runs the rescan, whose reconcile unbinds what this peer saw and is gone
// (A11-1) and holds a mass unbind (Am. 7 18.2).
//
// The row's three arms: a directory of 30 files renamed out of the root, all
// 30 unbound; renamed within it, bound at the new paths and unbound at the
// old; a directory holding more than max_unbind_fraction of the root renamed
// out, held (the control). Each of the first two runs beside 31 files that
// stay, so the 30 are under the default fraction of 0.5.
// Mutation, the row's: only the directory's own path unbound (flush's
// subtreeGone never set) → the moved and renamed arms red, the files still
// bound, and the control red (nothing is held).

// thirty is a directory of HFS-27's 30 files, some nested.
func thirty(dir string) []string {
	var out []string
	for i := 0; i < 30; i++ {
		sub := ""
		if i%3 == 0 {
			sub = "deep/"
		}
		out = append(out, fmt.Sprintf("%s/%sf%02d.txt", dir, sub, i))
	}
	return out
}

// staying is 31 files that stay, so the moved 30 are under the fraction.
func staying() []string {
	var out []string
	for i := 0; i < 31; i++ {
		out = append(out, fmt.Sprintf("keep/k%02d.txt", i))
	}
	return out
}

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

func TestHFS27_ADirectoryMovedOutOfTheRootIsUnbound(t *testing.T) {
	gone := thirty("gone")
	_, dir, bound := movedOutRig(t, append(staying(), gone...)...)
	out := t.TempDir()
	if err := os.Rename(filepath.Join(dir, "gone"), filepath.Join(out, "gone")); err != nil {
		t.Fatal(err)
	}
	if !waitFor(t, func() bool {
		for _, rel := range gone {
			if bound(rel) {
				return false
			}
		}
		return true
	}) {
		var still []string
		for _, rel := range gone {
			if bound(rel) {
				still = append(still, rel)
			}
		}
		t.Fatalf("HFS-27: a directory of 30 files moved out of the root left %d bound: %v", len(still), still)
	}
	for _, rel := range staying() {
		if !bound(rel) {
			t.Errorf("HFS-27: %s was unbound with the directory that left", rel)
		}
	}
}

// HFS-27's second arm: a directory of 30 files renamed within the root is
// bound at the new paths, and the old paths, which no disk holds, are not.
func TestHFS27_ADirectoryRenamedWithinTheRootLeavesNoOldPath(t *testing.T) {
	old, renamed := thirty("old"), thirty("new")
	_, dir, bound := movedOutRig(t, append(staying(), old...)...)
	if err := os.Rename(filepath.Join(dir, "old"), filepath.Join(dir, "new")); err != nil {
		t.Fatal(err)
	}
	settled := func() bool {
		for i := range old {
			if bound(old[i]) || !bound(renamed[i]) {
				return false
			}
		}
		return true
	}
	if !waitFor(t, settled) {
		var wrong []string
		for i := range old {
			if bound(old[i]) {
				wrong = append(wrong, old[i]+" bound")
			}
			if !bound(renamed[i]) {
				wrong = append(wrong, renamed[i]+" unbound")
			}
		}
		t.Fatalf("HFS-27: after renaming old/ to new/ (30 files): %v", wrong)
	}
}

// HFS-27's control (Am. 7 18.2): a directory holding most of the root moved
// out is a mass unbind, and waits for the owner.
func TestHFS27_ADirectoryHoldingMostOfTheRootMovedOutIsHeld(t *testing.T) {
	w, dir, bound := movedOutRig(t, "a.txt", "big/1.txt", "big/2.txt", "big/3.txt")
	if err := os.Rename(filepath.Join(dir, "big"), filepath.Join(t.TempDir(), "big")); err != nil {
		t.Fatal(err)
	}
	if !waitFor(t, func() bool {
		return watcherState(w.cs, w.li, w.root.Name).Status == "held"
	}) {
		t.Fatalf("HFS-27 control: 3 of 4 files moved out: status %q, want held", watcherState(w.cs, w.li, w.root.Name).Status)
	}
	if !bound("big/1.txt") || !bound("a.txt") {
		t.Error("HFS-27 control: a held mass unbind unbound a file")
	}
}
