package main

import (
	"slices"
	"testing"

	"go.entitychurch.org/entity-core-go/cmd/internal/config"
)

// TestFilesExclusions: the operator's entries always; the peer's own state
// (~/.entity) only while -files-exclude-own-state is on, which is the
// default. Off, nothing of the peer's is added (§8.4: the list is the
// operator's).
func TestFilesExclusions(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	dir, err := config.EntityDir()
	if err != nil {
		t.Fatal(err)
	}
	on, err := filesExclusions([]string{".ssh", "*.pem"}, true, "")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(on, dir) || !slices.Contains(on, ".ssh") || !slices.Contains(on, "*.pem") {
		t.Errorf("own state on: %v, want the entries and %s", on, dir)
	}
	off, err := filesExclusions([]string{".ssh"}, false, "")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(off, []string{".ssh"}) {
		t.Errorf("own state off: %v, want the operator's entries only", off)
	}
}
