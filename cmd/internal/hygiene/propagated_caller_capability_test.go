package hygiene

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// propagatedReadAllowed lists every function that may touch the propagated
// caller capability (HandlerContext.PropagatedCallerCapability, or its
// accessor AttributionCapability), with why. The propagated value serves
// attribution and nothing else: every check at an in-process sub-dispatch is
// judged under the sub-dispatch's authority, never under it (core §5.2 state
// (b); §6.8 *Propagated caller capability is not a dispatch gate*; -C
// Amendment 6 row 64). A new reader fails here until it is listed with a
// reason that is not authorization.
var propagatedReadAllowed = map[string]string{
	"core/handler/handler.go:AttributionCapability": "the accessor",
	"core/handler/handler.go:mutationContext":       "attribution: history's caller_capability (§6.8 Context propagation)",
	"core/protocol/local.go:makeLocalExecute":       "propagates the initiator to the child, unchanged, or re-roots it (§3.6b)",
	"ext/revision/apply.go:peerOwnAct":              "clears it on the peer's own act, which has no initiator",
}

// TestNoCheckReadsThePropagatedCallerCapability is -C Amendment 6 row 64's
// enforcement point. Until 2026-12-09 the propagated initiator WAS the child's
// CallerCapability, the field every check reads, so a handler whose grant is
// narrower than its caller sub-dispatched revoke, configure, request and
// every other checked operation with its caller's authority, the escalation
// §6.8 forbids and calls wire-invisible. The value now lives in a field of
// its own, and this scan holds it to attribution.
func TestNoCheckReadsThePropagatedCallerCapability(t *testing.T) {
	root := repoRoot(t)
	fset := token.NewFileSet()
	scanned := 0
	seen := map[string]bool{}
	var hits []string
	for _, top := range []string{"core", "ext", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			scanned++
			rel, _ := filepath.Rel(root, p)
			rel = filepath.ToSlash(rel)
			for _, decl := range f.Decls {
				fd, ok := decl.(*ast.FuncDecl)
				if !ok || fd.Body == nil {
					continue
				}
				key := rel + ":" + fd.Name.Name
				if fd.Name.Name == "AttributionCapability" {
					// The accessor's own body reads the field.
					seen[key] = true
				}
				ast.Inspect(fd.Body, func(n ast.Node) bool {
					var name string
					var pos token.Pos
					switch x := n.(type) {
					case *ast.SelectorExpr:
						name, pos = x.Sel.Name, x.Pos()
					case *ast.KeyValueExpr:
						if id, ok := x.Key.(*ast.Ident); ok {
							name, pos = id.Name, x.Pos()
						}
					}
					if name != "PropagatedCallerCapability" && name != "AttributionCapability" {
						return true
					}
					seen[key] = true
					if _, ok := propagatedReadAllowed[key]; !ok {
						hits = append(hits, key+" line "+strconv.Itoa(fset.Position(pos).Line))
					}
					return true
				})
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	// Fail closed on its own inputs: a scan that read nothing, or found
	// fewer readers than the allowlist names, did not run.
	if scanned == 0 || len(seen) < len(propagatedReadAllowed) {
		var stale []string
		for k := range propagatedReadAllowed {
			if !seen[k] {
				stale = append(stale, k)
			}
		}
		sort.Strings(stale)
		t.Fatalf("scanned %d files and saw %d readers; allowlisted readers not found (the scan did not run, or a reader moved):\n  %s", scanned, len(seen), strings.Join(stale, "\n  "))
	}
	if len(hits) > 0 {
		sort.Strings(hits)
		t.Errorf("a read of the propagated caller capability outside the allowlist: it serves attribution only, and every check at a sub-dispatch reads CallerCapability, the sub-dispatch's authority (-C Am. 6 row 64):\n  %s", strings.Join(hits, "\n  "))
	}
	t.Logf("scanned %d files, %d readers, all listed", scanned, len(seen))
}
