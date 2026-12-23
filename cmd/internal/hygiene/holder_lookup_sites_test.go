package hygiene

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// TestNoHolderLookupOutsideTheWalk: "who holds a function under a quorum now"
// is answered once, by the rotation-road walk in ext/identity/holders.go
// (repair set §7.12 rules 1–2). Before cut G five go readers answered it
// separately, by looking up statements whose attesting is the quorum, and none
// of them could see a handoff, whose attesting is the old key. Fixing them one
// by one is how the sixth would have stayed wrong.
//
// Two shapes are swept:
//   - a call to attestation.FindAttestationsBy outside ext/attestation is a
//     road lookup, and lives in the walk;
//   - a function outside the walk that calls any attestation.FindAttestations*
//     and names types.FunctionController is a holder reader, and must be the
//     walk's caller or be listed below with the reason it asks a different
//     question.
//
// A site this scan cannot find is a scan that switched off: zero walk sites
// is a FAIL, not a pass.
func TestNoHolderLookupOutsideTheWalk(t *testing.T) {
	root := repoRoot(t)
	walk := map[string]bool{
		"ext/identity/holders.go:functionHolders": true,
		"ext/identity/holders.go:nextSteps":       true,
	}
	// A controller-naming lookup that is not "who holds controller now".
	listed := map[string]string{
		// v3.8 §12.3's grantee binding asks, per key, whether a local
		// grantee's own binding is live: repair set §7.14 item 4 rules it a
		// different question. Its word widens to any statement conferring a
		// function (cert, handoff, recovery); go has not built the widening
		// (a MAY Layer 2 post-gate; no row). ROLE §4.7's walk left this list
		// at cut H: recognition is identity_verify_cert (§7.14 item 5).
		"ext/identity/binding.go:CheckGranteeBinding": "§7.14 item 4: a different question",
		// §7.14 item 3's revocation arm asks which keys a counting
		// revocation reaches — statements naming the key, back along their
		// roads. Whether a reached key still holds is asked of the walk
		// (endHolders), never here.
		"ext/identity/cap_effects.go:roadRevoked": "§7.14 item 3: the keys a revocation reaches",
	}
	foundWalk := map[string]bool{}
	seenListed := map[string]bool{}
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
			f, err := parser.ParseFile(fset, p, nil, 0)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, p)
			rel = filepath.ToSlash(rel)
			// The names this file imports ext/attestation and core/types
			// under: until 2026-12-09 only the spellings `attestation.` and
			// `types.` were seen, so an alias or a dot import hid a lookup
			// (imports_test.go).
			att, typ := importNames(f, "ext/attestation"), importNames(f, "core/types")
			// A predicate passed by name (ROLE's controllerCertPredicate)
			// carries the controller test out of the function that looks up:
			// a function in this file that names FunctionController makes
			// every reference to it a controller reference.
			namesCtrl := map[string]bool{}
			for _, decl := range f.Decls {
				if fd, ok := decl.(*ast.FuncDecl); ok && fd.Body != nil && fd.Recv == nil {
					for _, r := range pkgMembers(fd.Body, typ) {
						if r.member == "FunctionController" {
							namesCtrl[fd.Name.Name] = true
						}
					}
				}
			}
			for _, decl := range f.Decls {
				fd, ok := decl.(*ast.FuncDecl)
				if !ok || fd.Body == nil {
					continue
				}
				site := rel + ":" + fd.Name.Name
				by, find, ctrl := false, false, false
				ast.Inspect(fd.Body, func(n ast.Node) bool {
					if id, ok := n.(*ast.Ident); ok && id.Name != fd.Name.Name && namesCtrl[id.Name] {
						ctrl = true
					}
					return true
				})
				for _, r := range pkgMembers(fd.Body, att) {
					switch {
					case r.member == "FindAttestationsBy":
						by, find = true, true
					case strings.HasPrefix(r.member, "FindAttestations"):
						find = true
					}
				}
				for _, r := range pkgMembers(fd.Body, typ) {
					if r.member == "FunctionController" {
						ctrl = true
					}
				}
				switch {
				case walk[site]:
					if by {
						foundWalk[site] = true
					}
				case by:
					bad = append(bad, site+": FindAttestationsBy outside the holders walk")
				case find && ctrl:
					if _, ok := listed[site]; ok {
						seenListed[site] = true
					} else {
						bad = append(bad, site+": a controller lookup outside the holders walk")
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for site := range walk {
		if !foundWalk[site] {
			bad = append(bad, site+": the walk's own road lookup was not found — the scan is blind")
		}
	}
	for site, why := range listed {
		if !seenListed[site] {
			bad = append(bad, site+": listed ("+why+") but no longer a controller lookup — drop the entry")
		}
	}
	sort.Strings(bad)
	for _, b := range bad {
		t.Error(b)
	}
}
