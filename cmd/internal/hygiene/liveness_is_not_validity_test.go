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

// TestNoLivenessFilterCountsAnUnverifiedStatement: liveness never checks a
// statement's own signature (EXTENSION-ATTESTATION §4.3: "Signature
// validation is not part of liveness"), so a lookup that keeps what is live
// keeps what nobody signed. Every function outside ext/attestation that calls
// attestation.IsAttestationLive* must also verify the statement — through
// VerifiedAs/VerifiedAsAt, a verifier method, IdentityVerifyCert or the
// identity topology check — or say, in a comment carrying "liveness-only:",
// where the verification happens instead.
//
// Four shapes of this class were live at go: liveness counted unverified
// successors (companion DRAFT 3 item 15); QUORUM's walk counted an unsigned
// update and then an unsigned root under a signed child (DRAFT 10, 11); the
// identity-resolved resolver took an unsigned controller cert; ROLE
// recognition and the binding checker counted unsigned certs. Each was fixed
// as an instance and the next one was already in the tree. This scan is the
// sweep.
func TestNoLivenessFilterCountsAnUnverifiedStatement(t *testing.T) {
	root := repoRoot(t)
	verifiers := map[string]bool{
		"VerifiedAs": true, "VerifiedAsAt": true, "verifiedAs": true,
		"IdentityVerifyCert": true, "identityTopologySignature": true,
	}
	sites := 0
	var bad []string
	fset := token.NewFileSet()
	for _, top := range []string{"core", "ext", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if filepath.ToSlash(p) == filepath.ToSlash(filepath.Join(root, "ext", "attestation")) {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			f, err := parser.ParseFile(fset, p, nil, parser.ParseComments)
			if err != nil {
				return err
			}
			// The names this file imports ext/attestation under: until
			// 2026-12-09 only the spelling `attestation.` was seen, so a
			// call through an alias or a dot import was not (imports_test.go).
			att := importNames(f, "ext/attestation")
			for _, decl := range f.Decls {
				fd, ok := decl.(*ast.FuncDecl)
				if !ok || fd.Body == nil {
					continue
				}
				var liveAt []token.Pos
				for _, r := range pkgMembers(fd.Body, att) {
					if strings.HasPrefix(r.member, "IsAttestationLive") {
						liveAt = append(liveAt, r.pos)
					}
				}
				verifies := false
				ast.Inspect(fd.Body, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					var name string
					switch fn := call.Fun.(type) {
					case *ast.SelectorExpr:
						name = fn.Sel.Name
					case *ast.Ident:
						name = fn.Name
					}
					if verifiers[name] {
						verifies = true
					}
					return true
				})
				if len(liveAt) == 0 {
					continue
				}
				sites += len(liveAt)
				if verifies || funcSaysLivenessOnly(f, fd) {
					continue
				}
				for _, pos := range liveAt {
					rel, _ := filepath.Rel(root, fset.Position(pos).Filename)
					bad = append(bad, filepath.ToSlash(rel)+":"+strconv.Itoa(fset.Position(pos).Line)+" ("+fd.Name.Name+")")
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", top, err)
		}
	}
	// Fail closed on its own inputs: 8 call sites when written, 5 since cut G
	// (2026-11-10), when identity's phase 2, its resolver and its anchor
	// check became one walk (ext/identity/holders.go functionHolders).
	if sites < 5 {
		t.Fatalf("found only %d liveness call sites outside ext/attestation (5 since cut G) — the scan is not seeing the tree", sites)
	}
	for _, b := range bad {
		t.Errorf("%s: keeps what is live without verifying it — liveness does not check a statement's own signature, so this counts a statement nobody signed. Verify it (attestation.VerifiedAsAt with the reader's ctx), or name where it is verified in a \"liveness-only:\" comment", b)
	}
}

// funcSaysLivenessOnly: a comment inside fd (or its doc) carries
// "liveness-only:".
func funcSaysLivenessOnly(f *ast.File, fd *ast.FuncDecl) bool {
	if fd.Doc != nil && strings.Contains(fd.Doc.Text(), "liveness-only:") {
		return true
	}
	for _, cg := range f.Comments {
		if cg.Pos() >= fd.Body.Lbrace && cg.End() <= fd.Body.Rbrace && strings.Contains(cg.Text(), "liveness-only:") {
			return true
		}
	}
	return false
}
