package hygiene

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// callerCapDecode matches the decode of the CALLER's capability, the input to a
// Level 2 path check.
var callerCapDecode = regexp.MustCompile(`CapabilityTokenDataFromEntity\([\w.]*CallerCapability\)`)

// skipOnFailure matches what follows that decode when the failure branch
// skips the check: the check nested under `if err == nil {`, or an
// `if err != nil { return nil }` / `return true` that admits.
var skipOnFailure = regexp.MustCompile(`^\s*if\s+err\s*==\s*nil\s*\{|^\s*return\s+(nil|true)\b`)

// callerCapDecodeAllowed lists functions where a failed decode falling through
// is correct, with the reason. Adding a line is a claim that the site gates
// nothing.
var callerCapDecodeAllowed = map[string]string{
	"core/handler/handler.go:selectCapability": "attribution only: picks which authority a write is recorded under; the gate ran at dispatch",
}

// TestNoCallerCapabilityCheckRunsOnlyWhenDecodeSucceeds is the peer-id decode
// guard's rule (TestNoPeerIDCheckRunsOnlyWhenDecodeSucceeds) at the caller
// capability: a capability that is PRESENT and does not decode must refuse,
// never skip the path check. Bitten at core/tree checkPathPerm (fixed
// 2026-11-19), then again at tree get/put, HISTORY's checkHistoryAccess and
// CONTENT ingest (2026-11-20).
func TestNoCallerCapabilityCheckRunsOnlyWhenDecodeSucceeds(t *testing.T) {
	root := repoRoot(t)
	scanned, decodes := 0, 0
	var hits []string
	funcName := regexp.MustCompile(`^func (\([^)]*\) )?(\w+)`)
	for _, top := range []string{"core", "ext"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(p string, d os.DirEntry, err error) error {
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
			lines := strings.Split(string(b), "\n")
			fn := ""
			for i, line := range lines {
				if m := funcName.FindStringSubmatch(line); m != nil {
					fn = m[2]
				}
				if !callerCapDecode.MatchString(line) {
					continue
				}
				decodes++
				// The branch on the decode's error is the next one to three lines.
				for j := i + 1; j < len(lines) && j <= i+3; j++ {
					if !skipOnFailure.MatchString(lines[j]) {
						continue
					}
					if strings.Contains(lines[j], "return") && !strings.Contains(lines[j-1], "err != nil") {
						continue
					}
					if _, ok := callerCapDecodeAllowed[rel+":"+fn]; ok {
						break
					}
					hits = append(hits, rel+":"+strconv.Itoa(j+1)+" ("+fn+"): "+strings.TrimSpace(lines[j]))
					break
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", top, err)
		}
	}
	// Fail closed on its own input: a scan of nothing, or a pattern that
	// matches nothing, is not a pass.
	if scanned < 100 || decodes < 5 {
		t.Fatalf("scanned %d Go files and %d caller-capability decodes — the guard is not looking at the tree", scanned, decodes)
	}
	if len(hits) > 0 {
		t.Fatalf("a caller-capability path check is skipped when the decode fails (refuse 403 instead), or add the function to callerCapDecodeAllowed with the reason it gates nothing:\n  %s",
			strings.Join(hits, "\n  "))
	}
}
