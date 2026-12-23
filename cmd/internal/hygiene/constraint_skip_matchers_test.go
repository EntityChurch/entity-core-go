package hygiene

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// skipNothingMatcher matches a call of the three grant matchers that apply no
// §5.6 skip: they take no declared constraint keys, so an entry carrying a key
// its handler does not declare still authorizes. Their *ForHandler forms do
// not match (the name continues past the `(`).
var skipNothingMatcher = regexp.MustCompile(`\b(CheckPermission|CheckPermissionRelaxPeers|FindMatchingGrant)\(`)

// skipNothingAllowed lists every file that may call one, with why. Anything
// else deciding authority calls a *ForHandler form, or CheckPathPermission /
// CheckCallerPath, which skip by default.
var skipNothingAllowed = map[string]string{
	"core/capability/check.go":                       "the definitions, and CheckPermission's own call of FindMatchingGrant",
	"cmd/internal/validate/p_replaced_token_rows.go": "the validator's own probe of a token it minted; decides no authority at a peer",
}

// TestEveryGrantMatcherCallAppliesTheConstraintSkip: §5.6 — an entry carrying
// a constraint key the handler does not declare authorizes nothing. py found
// 24 grant readers that omitted the skip and failed open (py -08-c §2 item 3);
// go's sites all skip, but nothing stopped a new caller of a matcher that does
// not. The consult gate was the last production caller, until 2026-12-09.
func TestEveryGrantMatcherCallAppliesTheConstraintSkip(t *testing.T) {
	root := repoRoot(t)
	defs := 0
	var bad []string
	for _, top := range []string{"core", "ext", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, p)
			rel = filepath.ToSlash(rel)
			for i, line := range strings.Split(string(b), "\n") {
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(trimmed, "//") || !skipNothingMatcher.MatchString(line) {
					continue
				}
				if strings.HasPrefix(trimmed, "func ") {
					defs++
					continue
				}
				if _, ok := skipNothingAllowed[rel]; !ok {
					bad = append(bad, rel+":"+strconv.Itoa(i+1)+": "+trimmed)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", top, err)
		}
	}
	// Fail closed on its own inputs: the scan must see the three definitions.
	if defs != 3 {
		t.Fatalf("found %d of the 3 skip-nothing matcher definitions — the scan is not seeing core/capability/check.go", defs)
	}
	if len(bad) > 0 {
		t.Fatalf("%d call(s) of a grant matcher that applies no §5.6 constraint skip; call its *ForHandler form with the handler's declared keys, or list the file with a reason:\n  %s",
			len(bad), strings.Join(bad, "\n  "))
	}
}
