package hygiene

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// ruledOrderHeading is the section every handoff opens with: the work the
// operator ruled, step by step, and where go is in it.
const ruledOrderHeading = "## ⛔ Read first: the ruled order"

// TestNewestHandoffCarriesTheRuledOrder — the operator's ruled order (12-13,
// restated 12-15: go builds the forge and build chain, steps 1–6) is carried
// by the newest handoff, or the next session never sees it. Twice it was not:
// five sessions (12-13 → 12-14) carried only the previous session's
// follow-ups, and twelve more (12-15 (e) → 12-17 (d)) dropped the section
// the 12-15 (a) handoff said would open every handoff from then on. Each
// time the work drifted off the order with nothing in the tree noticing.
//
// docs/status never publishes (CANONICAL-DOCS.toml: publishes = false), so
// on a published clone the directory is absent and the test SKIPS, naming
// the directory, so the run says what it did. Where docs/status exists, an
// unreadable directory or no handoff in it fails: it is not a pass.
func TestNewestHandoffCarriesTheRuledOrder(t *testing.T) {
	dir := filepath.Join(repoRoot(t), "docs", "status")
	ents, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		t.Skipf("%s is absent: docs/status does not publish, so a published clone has no handoffs to check", dir)
	}
	if err != nil {
		t.Fatalf("read %s: %v (no handoffs to check is not a pass)", dir, err)
	}
	var handoffs []string
	for _, e := range ents {
		if !e.IsDir() && strings.HasPrefix(e.Name(), "HANDOFF-") && strings.HasSuffix(e.Name(), ".md") {
			handoffs = append(handoffs, e.Name())
		}
	}
	if len(handoffs) == 0 {
		t.Fatalf("no HANDOFF-*.md in %s (no handoffs to check is not a pass)", dir)
	}
	sort.Strings(handoffs) // HANDOFF-YYYY-MM-DD-<letter>-…: newest last
	newest := handoffs[len(handoffs)-1]
	b, err := os.ReadFile(filepath.Join(dir, newest))
	if err != nil {
		t.Fatalf("read %s: %v", newest, err)
	}
	if !strings.Contains(string(b), ruledOrderHeading) {
		t.Errorf("the newest handoff, %s, does not carry %q: copy the section forward from the previous one and update where go is in it. Owed lists are follow-ups; the order is the work", newest, ruledOrderHeading)
	}
}
