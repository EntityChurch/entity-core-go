package follow

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"go.entitychurch.org/entity-core-go/ext/revision"
)

// buildStamp is what a many-peer run built and ran (arch -17-a §2): the
// commit, whether the worktree was dirty (a digest of `git diff HEAD`), the
// code under test on disk, and the code under test as compiled where the
// build embeds it. A compiled digest that differs from the disk's means the
// run did not test the tree it names, and fails the run. Missing inputs are
// said as missing, never as clean.
type buildStamp struct {
	commit, diff, disk, compiled string
}

// revisionDir is ext/revision in the tree under test. go test runs the
// binary in the package's directory, so it is the working directory's
// parent. Not runtime.Caller: that is the path the build cache compiled,
// which for a second worktree with the same bytes is the first worktree's.
func revisionDir() string {
	wd, err := os.Getwd()
	if err != nil {
		return "unknown (getwd: " + err.Error() + ")"
	}
	return filepath.Dir(wd)
}

func takeBuildStamp() buildStamp {
	dir := revisionDir()
	var s buildStamp
	if out, err := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output(); err != nil {
		s.commit = "unknown (git: " + err.Error() + ")"
	} else {
		s.commit = strings.TrimSpace(string(out))
	}
	if out, err := exec.Command("git", "-C", dir, "diff", "HEAD").Output(); err != nil {
		s.diff = "unknown (git diff: " + err.Error() + ")"
	} else if len(out) == 0 {
		s.diff = "clean"
	} else {
		sum := sha256.Sum256(out)
		s.diff = "DIRTY sha256:" + hex.EncodeToString(sum[:])
	}
	s.disk = diskSourceDigest(dir)
	s.compiled = revision.CompiledSourceDigest()
	return s
}

// diskSourceDigest is revision.CompiledSourceDigest's digest, taken of the
// directory on disk: sha256 over the non-test sources in name order.
func diskSourceDigest(dir string) string {
	names, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		return "unreadable: " + err.Error()
	}
	var keep []string
	for _, n := range names {
		if !strings.HasSuffix(n, "_test.go") {
			keep = append(keep, n)
		}
	}
	if len(keep) == 0 {
		return "unreadable: no sources in " + dir
	}
	sort.Strings(keep)
	h := sha256.New()
	for _, n := range keep {
		b, err := os.ReadFile(n)
		if err != nil {
			return "unreadable: " + err.Error()
		}
		fmt.Fprintf(h, "%s\x00%d\x00", filepath.Base(n), len(b))
		h.Write(b)
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

func (s buildStamp) String() string {
	c := s.compiled
	switch {
	case c == "":
		c = "not recorded (this build does not embed its sources; -tags srcdigest records them)"
	case c == s.disk:
		c = "matches disk"
	default:
		c = "DIFFERS from disk: " + c
	}
	return fmt.Sprintf("commit %s · worktree %s · ext/revision on disk %s · compiled %s", s.commit, s.diff, s.disk, c)
}

// check fails the run where the binary did not compile the sources on disk,
// or where the sources changed while it ran.
func (s buildStamp) check(t *testing.T, end buildStamp) {
	t.Helper()
	if s.compiled != "" && s.compiled != s.disk {
		t.Errorf("build: the binary compiled ext/revision sources that differ from the worktree at start (compiled %s, disk %s): this run did not test the tree it names", s.compiled, s.disk)
	}
	if end.disk != s.disk || end.diff != s.diff || end.commit != s.commit {
		t.Errorf("build: the worktree changed during the run (start: %s; end: %s)", s, end)
	}
}
