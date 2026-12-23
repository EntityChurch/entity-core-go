package hygiene

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// A census that matches a call by its package-qualified spelling
// (`capability.ResolveGranterPeerID(`) is blind to the same call through an
// import alias (`corecap.ResolveGranterPeerID(`) or a dot import. py found one
// of its source censuses missing a construction behind an alias; at go,
// TestNoGranterFrameFallsBackToLocal could not see the two calls ext/handlers
// and ext/capability make through `corecap` (2026-12-09). The helpers below
// resolve the names a file actually imports a package under, from its import
// specs, so a census asks the file rather than assuming the spelling.

const ownModule = "go.entitychurch.org/entity-core-go/"

// importNames is every name f imports the package at rel (module-relative,
// e.g. "core/capability") under: its package name — the path's last element,
// which is every package's declared name in this tree — unless renamed, and
// "." for a dot import. Empty when f does not import it. A blank import binds
// no name.
func importNames(f *ast.File, rel string) map[string]bool {
	out := map[string]bool{}
	for _, spec := range f.Imports {
		p, err := strconv.Unquote(spec.Path.Value)
		if err != nil || p != ownModule+rel {
			continue
		}
		switch {
		case spec.Name == nil:
			out[path.Base(rel)] = true
		case spec.Name.Name == "_":
		default:
			out[spec.Name.Name] = true
		}
	}
	return out
}

// importNamesOf parses only src's import block. A file that does not parse
// fails the test: a census that skipped it would read clean.
func importNamesOf(t *testing.T, filename string, src []byte, rel string) map[string]bool {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), filename, src, parser.ImportsOnly)
	if err != nil {
		t.Fatalf("parse imports of %s: %v", filename, err)
	}
	return importNames(f, rel)
}

// qualifiedRef is a pattern for member (a regexp fragment, e.g.
// `ResolveGranterPeerID(FromIncluded)?\(`) reached through any of names: each
// as `name.member`, and a dot import as the bare member not preceded by a
// selector. Nil when names is empty — the file cannot reach the member.
func qualifiedRef(names map[string]bool, member string) *regexp.Regexp {
	var alts []string
	for n := range names {
		if n == "." {
			alts = append(alts, `(?:^|[^.\w])`+member)
			continue
		}
		alts = append(alts, `\b`+regexp.QuoteMeta(n)+`\.`+member)
	}
	if len(alts) == 0 {
		return nil
	}
	sort.Strings(alts)
	return regexp.MustCompile(strings.Join(alts, "|"))
}

// TestImportAliasResolution holds the helpers to the three spellings a census
// must see — default, renamed, dot — and to the one it must not.
func TestImportAliasResolution(t *testing.T) {
	src := `package x

import (
	"go.entitychurch.org/entity-core-go/core/types"
	corecap "go.entitychurch.org/entity-core-go/core/capability"
	. "go.entitychurch.org/entity-core-go/ext/attestation"
	_ "go.entitychurch.org/entity-core-go/core/protocol"
)
`
	f, err := parser.ParseFile(token.NewFileSet(), "x.go", src, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	for rel, want := range map[string]string{
		"core/types":      "types",
		"core/capability": "corecap",
		"ext/attestation": ".",
		"core/protocol":   "",
		"core/hash":       "",
	} {
		got := importNames(f, rel)
		if want == "" {
			if len(got) != 0 {
				t.Errorf("%s: names %v, want none", rel, got)
			}
			continue
		}
		if len(got) != 1 || !got[want] {
			t.Errorf("%s: names %v, want %q", rel, got, want)
		}
	}
	re := qualifiedRef(importNames(f, "core/capability"), `ResolveGranterPeerID\(`)
	dot := qualifiedRef(importNames(f, "ext/attestation"), `IsAttestationLive\w*\(`)
	if re == nil || dot == nil {
		t.Fatal("an imported package yields no pattern")
	}
	if !re.MatchString("f, err := corecap.ResolveGranterPeerID(g, s, l)") {
		t.Error("an aliased call is not matched")
	}
	if re.MatchString("f, err := capability.ResolveGranterPeerID(g, s, l)") {
		t.Error("the default spelling is matched in a file that renamed the import")
	}
	if !dot.MatchString("if IsAttestationLive(ix, h) {") || dot.MatchString("x.IsAttestationLive(ix, h)") {
		t.Error("a dot-imported call is not matched as a bare name, or a selector is")
	}
	if qualifiedRef(importNames(f, "core/hash"), `Sum\(`) != nil {
		t.Error("a package the file does not import yields a pattern")
	}
}

// pkgMembers is every reference in body to a member of a package imported
// under names, by member name and position: `name.Member` for each name, and
// a bare `Member` when the package is dot-imported (an identifier that is the
// selected half of some other selector is a field, never the package's).
func pkgMembers(body ast.Node, names map[string]bool) []pkgRef {
	if len(names) == 0 {
		return nil
	}
	sels := map[*ast.Ident]bool{}
	ast.Inspect(body, func(n ast.Node) bool {
		if s, ok := n.(*ast.SelectorExpr); ok {
			sels[s.Sel] = true
		}
		return true
	})
	var out []pkgRef
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectorExpr:
			if id, ok := x.X.(*ast.Ident); ok && names[id.Name] {
				out = append(out, pkgRef{x.Sel.Name, x.Pos()})
			}
		case *ast.Ident:
			if names["."] && !sels[x] {
				out = append(out, pkgRef{x.Name, x.Pos()})
			}
		}
		return true
	})
	return out
}

type pkgRef struct {
	member string
	pos    token.Pos
}
