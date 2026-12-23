package localfiles

import (
	"os"
	"path/filepath"
	"testing"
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
