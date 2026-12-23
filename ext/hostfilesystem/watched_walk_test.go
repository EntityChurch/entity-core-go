package hostfilesystem

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fsnotify/fsnotify"
)

// TestWatchedWalk_ADirectoryIsVisitedBeforeItIsRead pins the order the
// watcher's watch-then-list depends on: fn runs on a directory before its
// entries are listed, so a file created right after (the moment a watch is
// added) is still visited. filepath.Walk lists first, and a file created
// between its listing and the watch was reported by neither: the first files
// of a directory copied in were lost for good, ~3 in 1000 under a burst.
// Mutation: watchedWalk on filepath.Walk → "late" is never visited, red.
func TestWatchedWalk_ADirectoryIsVisitedBeforeItIsRead(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "early"), []byte("e"), 0o644); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	err := watchedWalk(dir, func(path string, info os.FileInfo) error {
		seen[filepath.Base(path)] = true
		if path == sub {
			// The watch is added here; a file created now must still be listed.
			return os.WriteFile(filepath.Join(sub, "late"), []byte("l"), 0o644)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !seen["early"] || !seen["late"] {
		t.Fatalf("visited %v: a file created as its directory was visited was not listed", seen)
	}
}

// TestWatcher_AnOverflowRescansTheRoot is §10.2: a watcher that is told the
// kernel discarded events rescans the root, so what changed while events were
// lost reaches the tree. No event loop runs here, so nothing but the rescan
// can bind the two files. Mutation: handleError only logs (go before
// 2026-12-13) → neither is bound, red.
func TestWatcher_AnOverflowRescansTheRoot(t *testing.T) {
	h, hctx, dir := newTestHandler(t)
	for _, rel := range []string{"a.txt", "sub/b.txt"} {
		p := filepath.Join(dir, rel)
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
	w.handleError(fsnotify.ErrEventOverflow)
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, a := hctx.LocationIndex.Get(RootPrefix("test") + "a.txt")
		_, b := hctx.LocationIndex.Get(RootPrefix("test") + "sub/b.txt")
		if a && b {
			break
		}
		if time.Now().After(deadline) {
			w.Stop()
			t.Fatalf("after an overflow: a.txt bound %v, sub/b.txt bound %v; want both (§10.2 rescan)", a, b)
		}
		time.Sleep(20 * time.Millisecond)
	}
	w.Stop()
}

// Am. 7 18.5 (arch -14-g §4): a walk that could not read part of the root
// says so. Until 2026-12-14 watchedWalk returned nil for every walk error and
// rescan discarded what it returned, so a half-finished walk read as a
// complete one; under Am. 6's rescan-unbind that unbinds everything the walk
// missed. An unreadable directory and a missing root are incomplete; a clean
// walk is not. Mutation: return nil on a walk error → both arms red.
func TestWatchedWalk_AnIncompleteWalkSaysSo(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a 000 directory")
	}
	dir := t.TempDir()
	locked := filepath.Join(dir, "locked")
	if err := os.MkdirAll(filepath.Join(locked, "inner"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "seen.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := watchedWalk(dir, func(string, os.FileInfo) error { return nil }); err != nil {
		t.Fatalf("control: a readable tree's walk reported %v", err)
	}
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	var seen bool
	err := watchedWalk(dir, func(p string, _ os.FileInfo) error {
		if filepath.Base(p) == "seen.txt" {
			seen = true
		}
		return nil
	})
	var inc *walkIncomplete
	if !errors.As(err, &inc) {
		t.Errorf("a walk past an unreadable directory returned %v, want walkIncomplete", err)
	}
	if !seen {
		t.Error("the walk stopped at the unreadable directory; it goes on and reports")
	}
	if err := watchedWalk(filepath.Join(dir, "absent"), func(string, os.FileInfo) error { return nil }); !errors.As(err, &inc) {
		t.Errorf("a walk of a missing root returned %v, want walkIncomplete", err)
	}
}
