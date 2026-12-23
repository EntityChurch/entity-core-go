package hygiene

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// granterResolve is a call that resolves a capability's granter — the frame
// its bare wildcards canonicalize against (§PR-8, §5.5a) — reached through
// whatever name the file imports core/capability under (imports_test.go).
// Until 2026-12-09 it matched the spelling `capability.` only, and the two
// calls made through `corecap` (ext/handlers, ext/capability) were unseen.
const granterResolve = `ResolveGranterPeerID(FromIncluded)?\(`

// granterResolveAllowed are call sites, file:function, whose error test is
// not on the very next line, with where it is and why the branch still
// refuses. Adding one is a claim about that branch.
var granterResolveAllowed = map[string]string{
	"ext/handlers/handler.go:handleRegister": "the caller's own frame may replace the result on the next line (CallerGranterFrame); the error is tested right after, and refuses 403 scope_exceeds_authority",
}

// TestNoGranterFrameFallsBackToLocal: a granter that does not resolve is a
// refusal, never the local peer's frame.
//
// Under core rev 7 R-1 nothing a request carries reaches the store, so "not
// found" is an ordinary outcome. A site that answers it with the local peer id
// reads a foreign granter's bare `*` as this peer's whole namespace. py had
// that live (its §PR-8 frame resolver, after R-1); go had the shape latent in
// ext/role until 2026-10-08. The rule each call site must keep: the error
// branch opens on the very next line and does not mention LocalPeerID.
var granterFuncName = regexp.MustCompile(`^func (\([^)]*\) )?(\w+)`)

func TestNoGranterFrameFallsBackToLocal(t *testing.T) {
	root := repoRoot(t)
	sites := 0
	seenAllowed := map[string]bool{}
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
			re := qualifiedRef(importNamesOf(t, p, b, "core/capability"), granterResolve)
			if re == nil {
				return nil
			}
			rel, _ := filepath.Rel(root, p)
			rel = filepath.ToSlash(rel)
			lines := strings.Split(string(b), "\n")
			fn := ""
			for i, line := range lines {
				if m := granterFuncName.FindStringSubmatch(line); m != nil {
					fn = m[2]
				}
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "func ") || !re.MatchString(line) {
					continue
				}
				sites++
				where := rel + ":" + strconv.Itoa(i+1)
				if _, ok := granterResolveAllowed[rel+":"+fn]; ok {
					seenAllowed[rel+":"+fn] = true
					continue
				}
				// A bare `return capability.ResolveGranterPeerID(...)` hands the
				// error to its caller, which this scan reaches as its own site.
				if strings.HasPrefix(trimmed, "return ") {
					continue
				}
				if i+1 >= len(lines) || !strings.Contains(lines[i+1], "err != nil") {
					bad = append(bad, where+": the next line does not test the error — "+trimmed)
					continue
				}
				// The error branch: from the test to its closing brace.
				for j := i + 1; j < len(lines); j++ {
					if strings.Contains(lines[j], "LocalPeerID") {
						bad = append(bad, where+": the error branch uses LocalPeerID (line "+strconv.Itoa(j+1)+")")
						break
					}
					if j > i+1 && strings.TrimSpace(lines[j]) == "}" {
						break
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", top, err)
		}
	}
	// Fail closed on its own inputs: 17 sites when written.
	if sites < 10 {
		t.Fatalf("matched only %d granter-resolution sites (17 when written) — the scan is not seeing the tree", sites)
	}
	for k := range granterResolveAllowed {
		if !seenAllowed[k] {
			bad = append(bad, k+": allowed, and no longer resolves a granter — remove it")
		}
	}
	if len(bad) > 0 {
		t.Fatalf("%d granter-resolution site(s) do not refuse an unresolvable granter:\n  %s", len(bad), strings.Join(bad, "\n  "))
	}
	t.Logf("%d granter-resolution sites, each refuses on error", sites)
}
