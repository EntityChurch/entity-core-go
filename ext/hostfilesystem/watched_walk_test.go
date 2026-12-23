package hostfilesystem

import (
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
