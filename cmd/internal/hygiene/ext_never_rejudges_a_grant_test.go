package hygiene

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// rejudgeShapes are the two ways a handler re-decides what the core's check
// already decided (core §5.2: a handler applies the entry that authorized the
// access, and any further decision from the caller's grants is made by
// check_permission, check_grant_covers or check_path_permission, never by
// matching grant fields itself):
//
//   - walking the presented capability's chain. Which chains are valid is
//     the core's (VerifyChain, §5.5); a handler that walks one is asking a
//     question of each link the core did not.
//   - rewriting a grant entry's scope, then matching the rewritten entry.
//     The withdrawn literal-grant rule reduced each entry to its "literal"
//     parts and re-ran the matcher on what was left.
//
// go built both twice (host/process 15.1, HOST-FILESYSTEM §7.1;
// core/handler.LiteralChain), withdrawn 2026-12-13.
var rejudgeShapes = map[string]*regexp.Regexp{
	"walks the presented chain":      regexp.MustCompile(`\bChainOf\(`),
	"rewrites a grant entry's scope": regexp.MustCompile(`\.(Handlers|Resources|Operations)\.(Include|Exclude)\s*=[^=]`),
}

// rejudgeAllowed lists every file that may take one of those shapes, with
// why it is the core's check or no caller's grant. Empty: a new site fails
// here until it says why it is not a handler re-judging a grant.
var rejudgeAllowed = map[string]string{}

// TestNoHandlerReJudgesAGrant scans ext/ and core/handler (where a shared
// helper for extensions would live) for the two shapes. Tests are not
// scanned. It fails closed on its own inputs: a tree with nothing scanned,
// or a pattern that no longer matches the shape it names, is a failure.
func TestNoHandlerReJudgesAGrant(t *testing.T) {
	for name, re := range rejudgeShapes {
		sample := map[string]string{
			"walks the presented chain":      "chain, err := capability.ChainOf(authority, hctx.ChainResolver())",
			"rewrites a grant entry's scope": "lit.Handlers.Include = nil",
		}[name]
		if sample == "" || !re.MatchString(sample) {
			t.Fatalf("the %q pattern does not match its own sample %q: the gate is switched off", name, sample)
		}
	}
	if rejudgeShapes["rewrites a grant entry's scope"].MatchString("if g.Handlers.Include == nil {") {
		t.Fatal("the scope-rewrite pattern matches a comparison")
	}
	root := repoRoot(t)
	scanned := 0
	var found []string
	for _, dir := range []string{"ext", filepath.Join("core", "handler")} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d os.DirEntry, err error) error {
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
			for i, line := range strings.Split(string(b), "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), "//") {
					continue
				}
				for name, re := range rejudgeShapes {
					if re.MatchString(line) {
						if _, ok := rejudgeAllowed[rel]; !ok {
							found = append(found, rel+":"+strconv.Itoa(i+1)+" "+name+": "+strings.TrimSpace(line))
						}
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if scanned < 50 {
		t.Fatalf("scanned %d files under ext/ and core/handler: the tree is not where this test looks", scanned)
	}
	for _, f := range found {
		t.Errorf("%s — a handler decides from the caller's grants only through check_permission, check_grant_covers or check_path_permission (core §5.2); a grant too broad is fixed in the grant. If this site is not that, add it to rejudgeAllowed with why", f)
	}
}
