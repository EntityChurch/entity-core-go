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

// TestNoIncludedLoopChoosesBeforeItVerifies: a loop over a wire-supplied
// included map must not choose one candidate by some other key before
// anything verifies it (post-0.8.3.29 F160). included is outside every signed
// root, so whoever can add to it chooses what sorts first and how many of a
// kind there are.
//
// TestNoSignatureLoopCommitsToTheFirstCandidate (F159) looks for an early
// return on a failed verify, and it was green while two sites had this shape:
// VerifySessionHello took the first system/peer deriving to the proof's
// peer_id and `break` (fixed 2026-10-19), and AcceptReentryGrant took the one
// system/capability/token and refused a second (fixed 2026-10-20). Two
// spellings, so two rules:
//
//   - a `break` that commits to a candidate sits under a condition that calls a
//     verification (a function named *Verif* or *SignedBy*);
//   - nothing refuses because a candidate is the second of its kind (`if found
//     { return … }` where found is set in the same loop).
//
// Scoped to core/ and ext/, the trust boundary. The validator's loops read a
// target's answers, which it chose to ask for.
func TestNoIncludedLoopChoosesBeforeItVerifies(t *testing.T) {
	root := repoRoot(t)
	loops := 0
	var bad []string
	fset := token.NewFileSet()
	at := func(n ast.Node) string {
		pos := fset.Position(n.Pos())
		rel, _ := filepath.Rel(root, pos.Filename)
		return filepath.ToSlash(rel) + ":" + strconv.Itoa(pos.Line)
	}
	for _, top := range []string{"core", "ext"} {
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
				if !ok || !mentionsIncluded(rs.X) {
					return true
				}
				loops++
				set := assignedIdents(rs.Body)
				var walk func(s ast.Stmt, verified bool)
				walk = func(s ast.Stmt, verified bool) {
					switch x := s.(type) {
					case *ast.BranchStmt:
						if x.Tok == token.BREAK && x.Label == nil && !verified {
							bad = append(bad, at(x)+": a loop over included breaks on a candidate nothing has verified — try every candidate (F160)")
						}
					case *ast.IfStmt:
						if id, ok := x.Cond.(*ast.Ident); ok && set[id.Name] && returnsDirectly(x.Body) {
							bad = append(bad, at(x)+": a loop over included refuses a second candidate of a kind — resolve the one the request names, by hash (F160)")
						}
						for _, b := range x.Body.List {
							walk(b, verified || callsVerification(x.Cond))
						}
						if x.Else != nil {
							walk(x.Else, verified)
						}
					case *ast.BlockStmt:
						for _, b := range x.List {
							walk(b, verified)
						}
					}
					// switch/select/nested loops: an unlabeled break there
					// leaves that statement, not this loop.
				}
				for _, s := range rs.Body.List {
					walk(s, false)
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", top, err)
		}
	}
	// Fail closed on its own inputs: 18 loops over included in core/ and ext/
	// when written.
	if loops < 12 {
		t.Fatalf("found only %d loops over included in core/ and ext/ (18 when written) — the scan is not seeing the tree", loops)
	}
	for _, b := range bad {
		t.Error(b)
	}
}

func mentionsIncluded(e ast.Expr) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.Ident:
			found = found || strings.EqualFold(x.Name, "included")
		case *ast.SelectorExpr:
			found = found || strings.EqualFold(x.Sel.Name, "included")
		}
		return !found
	})
	return found
}

// assignedIdents is every identifier assigned within body.
func assignedIdents(body *ast.BlockStmt) map[string]bool {
	out := map[string]bool{}
	ast.Inspect(body, func(n ast.Node) bool {
		if as, ok := n.(*ast.AssignStmt); ok {
			for _, l := range as.Lhs {
				if id, ok := l.(*ast.Ident); ok {
					out[id.Name] = true
				}
			}
		}
		return true
	})
	return out
}

func callsVerification(e ast.Expr) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return !found
		}
		name := ""
		switch fn := call.Fun.(type) {
		case *ast.Ident:
			name = fn.Name
		case *ast.SelectorExpr:
			name = fn.Sel.Name
		}
		if strings.Contains(name, "Verif") || strings.Contains(name, "SignedBy") {
			found = true
		}
		return !found
	})
	return found
}
