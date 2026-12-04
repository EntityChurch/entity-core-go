package hygiene

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestNoSignatureLoopCommitsToTheFirstCandidate: a loop over signature
// candidates must never refuse on the first one that fails to verify
// (§5.5 signature_verifies, 0.8.3.29 F159). included is outside every signed
// root, so whoever can add to it chooses which candidate comes first.
//
// The shape is `for … range … { … TypeSignature … if !crypto.Verify(…) {
// return … } }`. Arch's ruling named four sites and go fixed four; rust found
// nine in its tree and py seven, and go then found two more of its own
// (reentry-grant acceptance and the pre-session authenticate) plus one in the
// validator. A list did not sweep the class, so this scan is the sweep.
func TestNoSignatureLoopCommitsToTheFirstCandidate(t *testing.T) {
	root := repoRoot(t)
	loops := 0
	var bad []string
	fset := token.NewFileSet()
	for _, top := range []string{"core", "ext", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			f, err := parser.ParseFile(fset, p, nil, 0)
			if err != nil {
				return err
			}
			ast.Inspect(f, func(n ast.Node) bool {
				rs, ok := n.(*ast.RangeStmt)
				if !ok || !mentionsSignatureType(rs.Body) {
					return true
				}
				loops++
				ast.Inspect(rs.Body, func(m ast.Node) bool {
					if _, lit := m.(*ast.FuncLit); lit {
						return false
					}
					is, ok := m.(*ast.IfStmt)
					if !ok || !isNegatedVerify(is.Cond) || !returnsDirectly(is.Body) {
						return true
					}
					rel, _ := filepath.Rel(root, fset.Position(is.Pos()).Filename)
					bad = append(bad, filepath.ToSlash(rel)+":"+strconv.Itoa(fset.Position(is.Pos()).Line))
					return true
				})
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", top, err)
		}
	}
	// Fail closed on its own inputs: 27 signature loops when written.
	if loops < 20 {
		t.Fatalf("found only %d loops over signature candidates (27 when written) — the scan is not seeing the tree", loops)
	}
	for _, b := range bad {
		t.Errorf("%s: a signature loop returns on the first candidate that does not verify — try every candidate, refuse only when none verifies (F159)", b)
	}
}

func mentionsSignatureType(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectorExpr:
			if x.Sel.Name == "TypeSignature" {
				found = true
			}
		case *ast.BasicLit:
			if x.Value == `"system/signature"` {
				found = true
			}
		}
		return !found
	})
	return found
}

func isNegatedVerify(e ast.Expr) bool {
	u, ok := e.(*ast.UnaryExpr)
	if !ok || u.Op != token.NOT {
		return false
	}
	call, ok := u.X.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "Verify"
}

func returnsDirectly(b *ast.BlockStmt) bool {
	for _, s := range b.List {
		if _, ok := s.(*ast.ReturnStmt); ok {
			return true
		}
	}
	return false
}
