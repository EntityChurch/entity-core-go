package hygiene

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// absentCapTest matches a branch on the caller's capability being absent,
// or on a compute evaluation's capability (EvalContext.Capability, the
// authority lookup/tree and compute/apply read under) being absent: the
// evaluator skipped its checks on a zero one until arch -07-h §2 item 3.
var absentCapTest = regexp.MustCompile(`(CallerCapability|ctx\.Capability)\.ContentHash\.IsZero\(\)`)

// absentCapAllowed lists every function that may branch on an absent caller
// capability directly, with what its zero branch does. Adding a line is a
// claim that the branch is not "no capability, so allow": that reading is
// core -C Amendment 1's fail-open, and a new site uses PeerOwnAct or
// NoAuthority instead.
var absentCapAllowed = map[string]string{
	"core/handler/handler.go:PeerOwnAct":                    "the predicate itself",
	"core/handler/handler.go:NoAuthority":                   "the predicate itself",
	"core/handler/handler.go:CheckPathCapability":           "zero passes only under PeerOwnAct, else 403",
	"core/handler/handler.go:CheckCallerPathIn":             "zero passes only under PeerOwnAct, else 403",
	"core/handler/handler.go:selectCapability":              "attribution only: which authority a write is recorded under",
	"core/handler/handler.go:mutationContext":               "attribution only: records the caller hash when present",
	"core/handler/handler.go:principalMay":                  "zero admits only under PeerOwnAct, else denies every read",
	"core/tree/operations.go:checkPathPerm":                 "zero returns PeerOwnAct()",
	"ext/capability/handler.go:handleRequest":               "zero refuses 401",
	"ext/capability/handler.go:handleDelegate":              "zero refuses 401",
	"ext/compute/handler.go:initBudget":                     "budget narrowing only; zero narrows nothing, authority is decided at dispatch",
	"ext/compute/eval.go:evalLookupTree":                    "zero reads only under PeerOwnAct, else permission_denied (-07-h item 3)",
	"ext/compute/eval.go:computeBoundReadable":              "zero admits nothing; the peer's own act is decided before, by its mark",
	"ext/compute/eval_apply.go:dualCheck":                   "zero skips the ceiling only under PeerOwnAct, else permission_denied (-07-h item 3)",
	"ext/content/handler.go:handleIngest":                   "NoAuthority refuses first; the branch only selects the path check",
	"ext/content/handler.go:principalMayGet":                "zero returns PeerOwnAct()",
	"ext/continuation/resume.go:handleResume":               "zero presents nothing, so the target is checked against the handler's empty grant",
	"ext/history/handler.go:checkHistoryAccess":             "zero passes only under PeerOwnAct, else denied",
	"ext/revision/admit.go:principalMayGet":                 "zero returns PeerOwnAct()",
	"ext/role/ops.go:handleDefine":                          "zero refuses 403",
	"ext/role/ops.go:handleAssign":                          "zero refuses 403",
	"ext/role/ops.go:handleReDerive":                        "zero refuses 403",
	"ext/storagesubstitutesources/cap.go:checkConsultGrant": "zero refuses (fail closed)",
	"ext/subscription/handler.go:HandleSubscribe":           "zero refuses include_payload 403",
}

// TestNoAbsentCapabilityReadsAsThePeersOwnAct is core -C Amendment 1's rule
// at every site that branches on an absent caller capability: an act is the
// peer's own only by the origin its dispatch carries (HandlerContext.Origin),
// never because a capability is missing. go read a zero capability as the
// peer's own at CheckCallerPathIn, CheckPathCapability, the tree handler's
// get/put/extract, HISTORY, CONTENT ingest, QUERY's filter and REVISION's
// admission readers until 2026-11-21 (arch -21-r §1.1). A new branch fails
// here until it is listed with what its zero branch does.
func TestNoAbsentCapabilityReadsAsThePeersOwnAct(t *testing.T) {
	root := repoRoot(t)
	funcName := regexp.MustCompile(`^func (\([^)]*\) )?(\w+)`)
	scanned := 0
	seen := map[string]bool{}
	var hits []string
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
			fn := ""
			for i, line := range strings.Split(string(b), "\n") {
				if m := funcName.FindStringSubmatch(line); m != nil {
					fn = m[2]
				}
				if !absentCapTest.MatchString(line) {
					continue
				}
				key := rel + ":" + fn
				seen[key] = true
				if _, ok := absentCapAllowed[key]; !ok {
					hits = append(hits, key+" line "+strconv.Itoa(i+1)+": "+strings.TrimSpace(line))
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	// Fail closed on its own inputs: a walk that read nothing, or matched
	// nothing, is a scan that did not run, never a clean one.
	if scanned == 0 || len(seen) == 0 {
		t.Fatalf("scanned %d files, matched %d sites: the scan did not run", scanned, len(seen))
	}
	var stale []string
	for k := range absentCapAllowed {
		if !seen[k] {
			stale = append(stale, k)
		}
	}
	sort.Strings(stale)
	if len(stale) > 0 {
		t.Errorf("allowlisted sites no longer branch on an absent capability (remove them):\n  %s", strings.Join(stale, "\n  "))
	}
	if len(hits) > 0 {
		t.Errorf("a branch on an absent caller capability outside the allowlist; use PeerOwnAct/NoAuthority (core -C Amendment 1), or list it with what its zero branch does:\n  %s", strings.Join(hits, "\n  "))
	}
	t.Logf("scanned %d files, %d sites, all listed", scanned, len(seen))
}

// handBuiltContextAllowed lists the HandlerContext literals that may leave
// Origin unset (OriginRequest), with why. Everything else built by hand says
// whose act it is.
var handBuiltContextAllowed = map[string]string{
	"core/protocol/execute.go:handleExecute":     "the wire entry: a caller's request, its capability verified at §5.2",
	"core/protocol/execute.go:dispatchToHandler": "the connect handshake: the session's own operation, runs no caller check",
}

// TestEveryHandBuiltContextStatesItsOrigin — core -C Amendment 1's other half:
// a context built outside the dispatcher's propagation states Origin
// explicitly. The unset value fails closed, which is right for a caller's
// request and silently wrong for the peer's own act: on 2026-11-21 the
// validator's in-process §4.3 inline-include check built one with no Origin,
// its content get withheld everything, and the release gate went red at
// content.inline_include_* in passes 1, 6 and 8.
func TestEveryHandBuiltContextStatesItsOrigin(t *testing.T) {
	root := repoRoot(t)
	fset := token.NewFileSet()
	literals := 0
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
			rel, _ := filepath.Rel(root, p)
			rel = filepath.ToSlash(rel)
			for _, decl := range f.Decls {
				fd, ok := decl.(*ast.FuncDecl)
				if !ok || fd.Body == nil {
					continue
				}
				ast.Inspect(fd.Body, func(n ast.Node) bool {
					cl, ok := n.(*ast.CompositeLit)
					if !ok || !isHandlerContextType(cl.Type) {
						return true
					}
					literals++
					for _, el := range cl.Elts {
						if kv, ok := el.(*ast.KeyValueExpr); ok {
							if id, ok := kv.Key.(*ast.Ident); ok && id.Name == "Origin" {
								return true
							}
						}
					}
					key := rel + ":" + fd.Name.Name
					seen[key] = true
					if _, ok := handBuiltContextAllowed[key]; !ok {
						hits = append(hits, key+" line "+strconv.Itoa(fset.Position(cl.Pos()).Line))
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
	if literals == 0 {
		t.Fatal("found no HandlerContext literal: the scan did not run")
	}
	for k := range handBuiltContextAllowed {
		if !seen[k] {
			t.Errorf("allowlisted %s no longer builds an unmarked context (remove it)", k)
		}
	}
	if len(hits) > 0 {
		t.Errorf("a HandlerContext built by hand without Origin; say whose act it is (handler.OriginPeer or handler.OriginRequest), or list it:\n  %s", strings.Join(hits, "\n  "))
	}
	t.Logf("%d HandlerContext literals checked", literals)
}

func isHandlerContextType(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.SelectorExpr:
		return x.Sel.Name == "HandlerContext"
	case *ast.Ident:
		return x.Name == "HandlerContext"
	}
	return false
}

// authorKeyedAllowed lists every function that still decides "the peer's own
// act" from the author (capability.AtCallersRequest) rather than the
// explicit state (HandlerContext.PeerOwnAct). Core -F F17 (Amendment 5
// §14.4) ruled it at register: the own act is an explicit state, and a mint
// is bounded by the authority its access runs under. A request whose author
// is this peer's own identity and which presents a capability is still a
// request. register moved (9cdbd4e2). The sites below are F17's shape at
// other operations, filed to arch as a side finding of the -07-i pass and not
// yet ruled there. A new site fails here.
var authorKeyedAllowed = map[string]string{
	"core/protocol/signature_handler.go:Handle": "keep's own-identity branch; filed with F17's shape",
	"ext/identity/configure.go:handleConfigure": "peer_config bound only when the author is not this peer; filed with F17's shape",
	"ext/continuation/resume.go:handleResume":   "deliver_to bound only when the author is not this peer; filed with F17's shape",
	"ext/continuation/install.go:handleInstall": "deliver_to bound only when the author is not this peer; filed with F17's shape",
	"ext/capability/handler.go:handleConfigure": "a policy entry bounded only when the author is not this peer; filed with F17's shape",
}

// TestNoNewOwnActIsReadFromTheAuthor is core -F F17's rule at every site that
// keys a mint's bound on who the author is. Three shapes of one mistake were
// found in one pass, F13 (a null at revoke and configure), C-3 (a null in
// compute's evaluator) and F17 (a null and an author at register), each one
// an own act inferred rather than read. It fails closed on its inputs.
func TestNoNewOwnActIsReadFromTheAuthor(t *testing.T) {
	root := repoRoot(t)
	call := regexp.MustCompile(`\bAtCallersRequest\(`)
	funcName := regexp.MustCompile(`^func (\([^)]*\) )?(\w+)`)
	scanned := 0
	seen := map[string]bool{}
	var hits []string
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
			fn := ""
			for i, line := range strings.Split(string(b), "\n") {
				if m := funcName.FindStringSubmatch(line); m != nil {
					fn = m[2]
				}
				if !call.MatchString(line) || strings.HasPrefix(strings.TrimSpace(line), "//") || strings.HasPrefix(line, "func ") {
					continue
				}
				key := rel + ":" + fn
				seen[key] = true
				if _, ok := authorKeyedAllowed[key]; !ok {
					hits = append(hits, key+" line "+strconv.Itoa(i+1)+": "+strings.TrimSpace(line))
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if scanned == 0 || len(seen) == 0 {
		t.Fatalf("scanned %d files, matched %d sites: the scan did not run", scanned, len(seen))
	}
	var stale []string
	for k := range authorKeyedAllowed {
		if !seen[k] {
			stale = append(stale, k)
		}
	}
	sort.Strings(stale)
	if len(stale) > 0 {
		t.Errorf("allowlisted sites no longer key on the author (remove them):\n  %s", strings.Join(stale, "\n  "))
	}
	if len(hits) > 0 {
		t.Errorf("a mint keyed on the author outside the allowlist; key the own act on HandlerContext.PeerOwnAct and bound the mint by the authority its access runs under (-F F17):\n  %s", strings.Join(hits, "\n  "))
	}
	t.Logf("scanned %d files, %d author-keyed sites, all listed", scanned, len(seen))
}
