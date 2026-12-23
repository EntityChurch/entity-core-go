package hygiene

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// firstEntryTermRead is a handler reading an entry's terms from the first
// passing entry alone. Core -P DRAFT 3 §1: the authorizing entry is the first
// that ADMITS the access, which only the handler can judge, so a handler that
// reads `allowances` or `constraints` picks it from hctx.Passing() through
// capability.AuthorizingEntry. Reading MatchingGrant's terms is first-wins:
// an earlier entry that grants less hides a later one that grants the access.
// go did it at four handlers (host/process, QUERY, COMPUTE, the SUBSTITUTE
// consult gate) until 2026-12-14.
var firstEntryTermRead = regexp.MustCompile(`MatchingGrant\)?\.(Allowances|Constraints)\b|(contentStoreAccessOf|computeConstraintsOfGrant)\((hctx|req\.Context)\.MatchingGrant\)`)

// TestNoHandlerReadsTermsFromTheFirstPassingEntry scans ext/ and core/handler
// for a term read off MatchingGrant. Tests are not scanned. It fails closed on
// its own inputs: a pattern that no longer matches its samples, or a scan
// that read nothing, is a failure.
func TestNoHandlerReadsTermsFromTheFirstPassingEntry(t *testing.T) {
	for _, sample := range []string{
		"if len(hctx.MatchingGrant.Allowances) == 0 {",
		"ecf.Decode(hctx.MatchingGrant.Constraints, &qc)",
		"HasContentStoreAccess: contentStoreAccessOf(hctx.MatchingGrant),",
	} {
		if !firstEntryTermRead.MatchString(sample) {
			t.Fatalf("the pattern does not match its own sample %q: the gate is switched off", sample)
		}
	}
	if firstEntryTermRead.MatchString("hctx.MatchingGrant = &passing[0]") {
		t.Fatal("the pattern matches an assignment of MatchingGrant, which reads no term")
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
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, p)
			for i, line := range strings.Split(string(b), "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), "//") {
					continue
				}
				if firstEntryTermRead.MatchString(line) {
					found = append(found, filepath.ToSlash(rel)+":"+strconv.Itoa(i+1)+": "+strings.TrimSpace(line))
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("scan %s: %v", dir, err)
		}
	}
	if scanned == 0 {
		t.Fatal("no source scanned: the gate is switched off")
	}
	for _, f := range found {
		t.Errorf("a term read from the first passing entry alone (core -P: pick the authorizing entry with capability.AuthorizingEntry over hctx.Passing()): %s", f)
	}
}
