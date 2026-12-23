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
var callerCapDecode = regexp.MustCompile(`(CapabilityTokenDataFromEntity|DecodeCapability)\([\w.]*CallerCapability\)`)

// untypedCallerCapDecode is the caller's capability read without its type.
var untypedCallerCapDecode = regexp.MustCompile(`CapabilityTokenDataFromEntity\([\w.]*CallerCapability\)`)

// skipOnFailure matches what follows that decode when the failure branch
// skips the check: the check nested under `if err == nil {`, or an
// `if err != nil { return nil }` / `return true` that admits.
// A skip is a branch that proceeds as if the decode succeeded, or a return
// that carries no refusal: `return nil`, `return true`, `return nil, nil`,
// `return nil, true`. `return nil, &Denied{…}` returns an empty result AND a
// refusal, which is not a skip.
var skipOnFailure = regexp.MustCompile(`^\s*if\s+err\s*==\s*nil\s*\{|^\s*return\s+(nil|true)\s*(,\s*(nil|true)\s*)?(//.*)?$`)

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
// CONTENT ingest (2026-11-20). It also refuses a decode of the caller's
// capability that does not read its type (core -H H2, 2026-12-07): a
// primitive/any carrying a token's fields was honored at every Level 2 check
// on the in-process road.
func TestNoCallerCapabilityCheckRunsOnlyWhenDecodeSucceeds(t *testing.T) {
	for _, skip := range []string{"\treturn nil", "\t\treturn true", "\treturn nil, nil", "\treturn nil, true", "\treturn nil // not ours", "\tif err == nil {"} {
		if !skipOnFailure.MatchString(skip) {
			t.Fatalf("the skip pattern does not match %q: the guard is switched off", skip)
		}
	}
	if skipOnFailure.MatchString("\treturn nil, &ConsultGateDenied{Reason: \"x\"}") {
		t.Fatal("the skip pattern matches a return that carries a refusal")
	}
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
				// Core -H H2: "decodable as a capability" includes its type.
				// The caller's capability may not have come through a chain
				// (an in-process entry), so no reader takes its fields alone.
				if untypedCallerCapDecode.MatchString(line) {
					hits = append(hits, rel+":"+strconv.Itoa(i+1)+" ("+fn+"): reads the caller capability without its type; use capability.DecodeCapability (-H H2)")
					continue
				}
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
