package validate

// check_set_digest — the second anchor of a published number.
//
// GUIDE-CONFORMANCE run discipline rule 7: a published number is dual-anchored,
// on the oracle commit AND a check_set_digest "over the exact assertions in
// the run (count + content)". A count, or a digest over check NAMES, tracks
// which checks ran, not what they assert, and the rule bans exactly that
// proxy. A release measured against a frozen check set (arch -21-u, R-21a-3)
// is named by this digest.
//
// What it covers. The digest is SHA-256 over:
//   - every check in the run, by `category.name`, whatever its severity, each
//     with the hash of the source of the function that declares it — so the
//     digest moves when an executed check's assertion changes;
//   - the hash of every other declaration in this package (helpers, probes,
//     extractors, constants, and functions whose checks are declared under a
//     name that cannot be read statically) — so it also moves when anything an
//     assertion could call changes.
//
// What it does not cover: code outside this package that the validator links
// (core libraries used to build requests). The oracle commit is the anchor for
// that, which is why the rule requires both.
//
// It fails closed on its own inputs: an index that cannot be built, read no
// files, or found no declared checks prints UNAVAILABLE, never a digest.

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"sort"
	"strconv"
	"strings"
	"sync"
)

//go:embed *.go
var validateSource embed.FS

// checkSetDigestVersion names the method; bump it when the method changes, so
// a digest from one method never matches one from another.
const checkSetDigestVersion = "entity-core-go check_set_digest v1"

type assertionIndex struct {
	byName map[string][]string // check name -> hashes of the functions declaring it
	shared string              // hash of every declaration not attributed to a check
	files  int
	err    error
}

var (
	assertionIndexOnce sync.Once
	assertionIndexVal  *assertionIndex
)

func loadAssertionIndex() *assertionIndex {
	assertionIndexOnce.Do(func() { assertionIndexVal = buildAssertionIndex(validateSource) })
	return assertionIndexVal
}

func buildAssertionIndex(src fs.FS) *assertionIndex {
	idx := &assertionIndex{byName: map[string][]string{}}
	names, err := fs.Glob(src, "*.go")
	if err != nil {
		idx.err = err
		return idx
	}
	sort.Strings(names)
	fset := token.NewFileSet()
	type parsed struct {
		name string
		src  []byte
		file *ast.File
	}
	var files []parsed
	consts := map[string]string{}
	for _, n := range names {
		if strings.HasSuffix(n, "_test.go") {
			continue
		}
		b, err := fs.ReadFile(src, n)
		if err != nil {
			idx.err = err
			return idx
		}
		f, err := parser.ParseFile(fset, n, b, parser.SkipObjectResolution)
		if err != nil {
			idx.err = err
			return idx
		}
		files = append(files, parsed{n, b, f})
		for _, d := range f.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, s := range gd.Specs {
				vs := s.(*ast.ValueSpec)
				for i, id := range vs.Names {
					if i < len(vs.Values) {
						if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
							if v, err := strconv.Unquote(lit.Value); err == nil {
								consts[id.Name] = v
							}
						}
					}
				}
			}
		}
	}
	idx.files = len(files)
	shared := sha256.New()
	for _, p := range files {
		fmt.Fprintf(shared, "file %s\n", p.name)
		for _, d := range p.file.Decls {
			body := p.src[fset.Position(d.Pos()).Offset:fset.Position(d.End()).Offset]
			fd, ok := d.(*ast.FuncDecl)
			if !ok {
				shared.Write(body)
				continue
			}
			declared, dynamic := declaredChecks(fd, consts)
			if len(declared) == 0 || dynamic {
				// A function declaring a check under a name that cannot be read
				// statically still has its content counted, here.
				shared.Write(body)
				if len(declared) == 0 {
					continue
				}
			}
			sum := sha256.Sum256(body)
			h := hex.EncodeToString(sum[:])
			for _, n := range declared {
				idx.byName[n] = append(idx.byName[n], h)
			}
		}
	}
	idx.shared = hex.EncodeToString(shared.Sum(nil))
	return idx
}

// declaredChecks returns the check names fd declares through
// Declare/DeclareSelf with a literal or package-constant name, and whether it
// declares any under a name it cannot read.
func declaredChecks(fd *ast.FuncDecl, consts map[string]string) (names []string, dynamic bool) {
	if fd.Body == nil {
		return nil, false
	}
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || (sel.Sel.Name != "Declare" && sel.Sel.Name != "DeclareSelf") {
			return true
		}
		switch a := call.Args[0].(type) {
		case *ast.BasicLit:
			if v, err := strconv.Unquote(a.Value); err == nil && a.Kind == token.STRING {
				names = append(names, v)
				return true
			}
		case *ast.Ident:
			if v, ok := consts[a.Name]; ok {
				names = append(names, v)
				return true
			}
		}
		dynamic = true
		return true
	})
	return names, dynamic
}

// computeCheckSetDigest is the digest over the checks in r. unattributed
// counts the checks whose name no declaring function claims (runtime-built
// names, results added without a runner); their content is in the shared
// hash, and their names are in the digest.
func computeCheckSetDigest(checks []CheckResult, idx *assertionIndex) (digest string, unattributed int, err error) {
	if idx == nil || idx.err != nil {
		if idx != nil {
			return "", 0, idx.err
		}
		return "", 0, fmt.Errorf("no assertion index")
	}
	if idx.files == 0 || len(idx.byName) == 0 {
		return "", 0, fmt.Errorf("assertion index read %d files and found %d declared checks", idx.files, len(idx.byName))
	}
	if len(checks) == 0 {
		return "", 0, fmt.Errorf("the run has no checks")
	}
	keys := make([]string, 0, len(checks))
	for _, c := range checks {
		keys = append(keys, c.Category+"."+c.Name)
	}
	sort.Strings(keys)
	h := sha256.New()
	fmt.Fprintf(h, "%s\nshared %s\ncount %d\n", checkSetDigestVersion, idx.shared, len(keys))
	for _, k := range keys {
		name := k[strings.Index(k, ".")+1:]
		hs := append([]string(nil), idx.byName[name]...)
		if len(hs) == 0 {
			unattributed++
			fmt.Fprintf(h, "%s -\n", k)
			continue
		}
		sort.Strings(hs)
		fmt.Fprintf(h, "%s %s\n", k, strings.Join(hs, ","))
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), unattributed, nil
}

// checkSetLine is the line printed beside the Summary.
func (r *Report) checkSetLine() string {
	if r.CheckSetDigest == "" {
		return "check_set_digest: UNAVAILABLE — " + r.CheckSetDigestError + " (this run has no second anchor and cannot be published)"
	}
	return fmt.Sprintf("check_set_digest: %s over %d checks (%d with no statically declared source; their content is in the shared hash)",
		r.CheckSetDigest, len(r.Checks), r.CheckSetUnattributed)
}
