package hygiene

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// A probe that draws or grinds its own input must not report its own failed
// draw as the peer's FAIL (CONFORMANCE-GATE-AND-ORACLE-AUTHORING.md, "A probe
// that draws its own input must not fail on its own draw" — ratified on its
// third bite, keystone G-K40-2). The oracle's convention: such an error wraps
// errOracleFixture, and fixtureOutcome reports it as unmeasured. This sweeps
// cmd/internal/validate for an error built in the words those failures use —
// "fixture:", "could not grind", "could not build" — that does not wrap the
// sentinel on the same line.
var fixtureErrorShape = regexp.MustCompile(`(Errorf|errors\.New)\("[^"]*(fixture:|could not grind|could not build)`)

func TestOracleFixtureErrorsWrapTheSentinel(t *testing.T) {
	root := repoRoot(t)
	dir := filepath.Join(root, "cmd", "internal", "validate")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	scanned, wrapped := 0, 0
	var hits []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		scanned++
		for i, line := range strings.Split(string(b), "\n") {
			if strings.Contains(line, "errOracleFixture)") && strings.Contains(line, "%w") {
				wrapped++
			}
			if fixtureErrorShape.MatchString(line) && !strings.Contains(line, "errOracleFixture") {
				hits = append(hits, e.Name()+":"+strconv.Itoa(i+1)+": "+strings.TrimSpace(line))
			}
		}
	}
	if scanned < 100 {
		t.Fatalf("scanned only %d files in %s — the guard is not looking at the oracle", scanned, dir)
	}
	// The sites that exist today wrap it. Zero would mean the convention was
	// renamed and this guard matches nothing.
	if wrapped < 4 {
		t.Fatalf("found %d errors wrapping errOracleFixture, want at least 4 — the guard has lost the convention it enforces", wrapped)
	}
	if len(hits) > 0 {
		t.Fatalf("an oracle fixture failure must wrap errOracleFixture so fixtureOutcome reports it unmeasured, never as the peer's FAIL:\n  %s", strings.Join(hits, "\n  "))
	}
}
