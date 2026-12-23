package hygiene

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// ownCodeContextAllowed lists every non-test site under ext/ that builds a
// handler.HandlerContext literal, with whose authority it carries. Code a
// handler runs with no dispatch writes through handler.OwnCodeContext, which
// judges every write against the handler's grant (core -C Amendment 8 §14);
// a hand-built context writes through TreeSet unchecked. Adding a line is a
// claim that the context is not a hook's write road.
var ownCodeContextAllowed = map[string]string{
	"ext/revision/auto_version.go:completeApplyHeld": "the standing context of §3j.2 at startup: CallerCapability is the record's capability, re-verified (standingHolds) before it binds anything, and each binding checked against it",
	"ext/revision/apply.go:standingContext":          "the standing context of §3j.2 on the handler's road: the same, built fresh so nothing of the later caller rides into it",
}

// TestNoExtensionMarksItsOwnCodeAsThePeers is core -C Amendment 8 §14 (arch
// B-513 ①, ⛔ security): only the peer's own code is peer-level. A hook, a
// sweep, a timer or a recovery is its handler's, and its writes are judged
// against that handler's grant. go marked five such sites OriginPeer
// (IDENTITY ×3, ROLE's exclusion sweep, REVISION's completion of an
// unfinished apply) until 2026-12-10, so each wrote with no check. No file
// under ext/ may name OriginPeer, and a hand-built HandlerContext there fails
// until it is listed with whose authority it carries.
func TestNoExtensionMarksItsOwnCodeAsThePeers(t *testing.T) {
	root := repoRoot(t)
	funcName := regexp.MustCompile(`^func (\([^)]*\) )?(\w+)`)
	literal := regexp.MustCompile(`handler\.HandlerContext\{`)
	scanned := 0
	seen := map[string]bool{}
	var hits []string
	err := filepath.WalkDir(filepath.Join(root, "ext"), func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		scanned++
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		fn := ""
		for i, line := range strings.Split(string(b), "\n") {
			if m := funcName.FindStringSubmatch(line); m != nil {
				fn = m[2]
			}
			code := line
			if j := strings.Index(code, "//"); j >= 0 {
				code = code[:j]
			}
			at := rel + ":" + strconv.Itoa(i+1)
			if strings.Contains(code, "handler.OriginPeer") {
				hits = append(hits, at+": marks an extension's own code as the peer's own act — use handler.OwnCodeContext")
			}
			if literal.MatchString(code) {
				key := rel + ":" + fn
				seen[key] = true
				if _, ok := ownCodeContextAllowed[key]; !ok {
					hits = append(hits, at+": a hand-built HandlerContext ("+key+") — a hook writes through handler.OwnCodeContext, or list it with whose authority it carries")
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// What this prints when its own inputs are missing: a scan of nothing is
	// not a pass.
	if scanned < 100 {
		t.Fatalf("scanned %d files under ext/: the walk did not reach the tree, so this gate measured nothing", scanned)
	}
	var stale []string
	for k := range ownCodeContextAllowed {
		if !seen[k] {
			stale = append(stale, k)
		}
	}
	sort.Strings(stale)
	for _, k := range stale {
		t.Errorf("allowed entry %q no longer matches: remove it from ownCodeContextAllowed", k)
	}
	if len(hits) > 0 {
		sort.Strings(hits)
		t.Errorf("a handler's own code is that handler's (core -C Am. 8 §14):\n  %s", strings.Join(hits, "\n  "))
	}
}
