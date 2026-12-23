package hygiene

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// Go's dial-only option (an SDK feature; core/handler's package doc) is
// enforced at one funnel in core/peer, establishRemote, with floors under the
// dials themselves. That holds only while every call that can begin a session
// stays behind the funnel. This is the check that it does.
//
// sessionOpeners are the calls that dial, begin a session over a connection,
// or reach an establishment seam. sessionSeams are the peer fields holding the
// §10.3 live-establishment seam and the §10.2 store-and-forward seam: every
// reference to them counts, since a seam read into a variable is a seam
// called.
var (
	sessionOpeners = map[string]bool{
		"Connect": true, "ConnectWebSocket": true, "ConnectVia": true, "ServeConn": true,
		"DiscoveryDial": true, "Dial": true, "DialContext": true, "DialTimeout": true, "DialTCP": true,
		"getRemoteConnection": true, "dialOrEstablish": true, "tryEstablishLive": true,
		"dialReusePort": true, "DialReusePort": true, "DialReflector": true,
	}
	sessionSeams = map[string]bool{"establishLive": true, "dispatchFallback": true}
)

// dialOnlyAllowed is every site in core/ and ext/ that may name a session
// opener, keyed "<file>:<enclosing func>:<name>", with the count and how it is
// gated. A new site fails until it is placed behind the funnel and listed; a
// listed site no longer present fails until it is removed.
var dialOnlyAllowed = map[string]struct {
	n   int
	why string
}{
	// The funnel and what only it reaches.
	"core/peer/remote.go:establishRemote:dialOrEstablish":            {1, "the funnel: the dial-only branch returns before it"},
	"core/peer/remote.go:dialOrEstablish:getRemoteConnection":        {1, "reached only from establishRemote"},
	"core/peer/remote.go:dialOrEstablish:tryEstablishLive":           {2, "reached only from establishRemote; tryEstablishLive is a floor"},
	"core/peer/remote.go:dialOrEstablish:establishLive":              {1, "a nil check, reached only from establishRemote"},
	"core/peer/remote.go:getRemoteConnection:Connect":                {1, "reached only from dialOrEstablish; Connect is a floor"},
	"core/peer/remote.go:getRemoteConnection:ConnectWebSocket":       {1, "reached only from dialOrEstablish; ConnectWebSocket is a floor"},
	"core/peer/remote.go:tryEstablishLive:establishLive":             {1, "the seam's one caller; a floor"},
	"core/peer/remote.go:SetLiveEstablish:establishLive":             {1, "installs the seam"},
	"core/peer/remote.go:SetDispatchFallback:dispatchFallback":       {1, "installs the seam"},
	"core/peer/remote.go:remoteExecute:dispatchFallback":             {2, "after establishRemote, below the ErrNoOpenConnection arm"},
	"core/peer/remote.go:RemoteExecuteWithIncluded:dispatchFallback": {2, "after establishRemote, below the ErrNoOpenConnection arm"},
	// The floors: each refuses under the mark before it dials.
	"core/peer/peer.go:Connect:DialContext":               {1, "floor"},
	"core/peer/peer.go:ConnectWebSocket:Dial":             {1, "floor"},
	"core/peer/session_conn.go:DiscoveryDial:DialContext": {1, "floor"},
	"core/peer/session_conn.go:DiscoveryDial:ConnectVia":  {1, "floor (DiscoveryDial refuses first)"},
	// Outside any dispatch the mark can reach.
	"ext/network/reachability.go:dialBack:DialContext":             {1, "a bare TCP probe, no session; check-reachability answers only a request on an accepted wire connection, whose ctx never carries the mark"},
	"ext/signaling/reuseport.go:dialReusePort:DialContext":         {1, "the punch dial: reached through Coordinator.Establish, the §10.3 seam (behind the funnel), or the responder loop, which no dispatch starts"},
	"ext/signaling/reuseport.go:DialReusePort:dialReusePort":       {1, "the exported punch dialer; no core/ or ext/ caller (a new one appears here), its cmd/ callers drive the punch inside the seam"},
	"ext/signaling/reuseport.go:DialReflector:dialReusePort":       {1, "the reflector dial for srflx gathering; no core/ or ext/ caller, its cmd/ caller is the GatherFunc the seam runs"},
	"ext/signaling/peerwiring/coordinator.go:Establish:ConnectVia": {1, "Establish is the §10.3 seam, reached only through tryEstablishLive"},
	"ext/signaling/peerwiring/coordinator.go:Respond:ServeConn":    {1, "the punch responder loop, which no dispatch starts; it serves an inbound session"},
}

// dialOnlyGuarded are the functions that must read the mark themselves: the
// funnel, the floors, and the two answers that refuse before store-and-forward.
var dialOnlyGuarded = map[string]string{
	"core/peer/remote.go:establishRemote":           "OpenConnectionOnlyFrom",
	"core/peer/remote.go:tryEstablishLive":          "OpenConnectionOnlyFrom",
	"core/peer/peer.go:Connect":                     "OpenConnectionOnlyFrom",
	"core/peer/peer.go:ConnectWebSocket":            "OpenConnectionOnlyFrom",
	"core/peer/session_conn.go:DiscoveryDial":       "OpenConnectionOnlyFrom",
	"core/peer/remote.go:remoteExecute":             "ErrNoOpenConnection",
	"core/peer/remote.go:RemoteExecuteWithIncluded": "ErrNoOpenConnection",
}

// TestEverySessionOpeningCallIsBehindTheDialOnlyFunnel scans every non-test
// .go file under core/ and ext/ (cmd/ tools dial freely; no SDK dispatch runs
// there). Missing inputs are not a pass: no files, or fewer sites than the
// allow-list names, fails.
func TestEverySessionOpeningCallIsBehindTheDialOnlyFunnel(t *testing.T) {
	root := repoRoot(t)
	found := map[string]int{}
	guards := map[string]bool{}
	files := 0
	for _, dir := range []string{"core", "ext"} {
		base := filepath.Join(root, dir)
		if _, err := os.Stat(base); err != nil {
			t.Fatalf("scan root %s is missing: %v — the check would scan nothing", base, err)
		}
		err := filepath.WalkDir(base, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			rel, _ := filepath.Rel(root, path)
			rel = filepath.ToSlash(rel)
			f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return fmt.Errorf("parse %s: %w", rel, err)
			}
			files++
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				key := rel + ":" + fn.Name.Name
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					switch x := n.(type) {
					case *ast.CallExpr:
						name := ""
						switch fun := x.Fun.(type) {
						case *ast.Ident:
							name = fun.Name
						case *ast.SelectorExpr:
							name = fun.Sel.Name
						}
						if sessionOpeners[name] {
							found[key+":"+name]++
						}
					case *ast.SelectorExpr:
						if sessionSeams[x.Sel.Name] {
							found[key+":"+x.Sel.Name]++
						}
					case *ast.Ident:
						if want, ok := dialOnlyGuarded[key]; ok && x.Name == want {
							guards[key] = true
						}
					}
					return true
				})
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", base, err)
		}
	}
	if files < 100 {
		t.Fatalf("parsed only %d files under core/ and ext/ — the walk is not seeing the tree", files)
	}

	var bad []string
	for k, n := range found {
		a, ok := dialOnlyAllowed[k]
		switch {
		case !ok:
			bad = append(bad, fmt.Sprintf("%s (%d): a call that can begin a session, outside the dial-only funnel's allow-list — route it through establishRemote, or gate it on handler.OpenConnectionOnlyFrom and list it with how it is gated", k, n))
		case a.n != n:
			bad = append(bad, fmt.Sprintf("%s: %d site(s), %d listed (%s) — review the new one and move the count", k, n, a.n, a.why))
		}
	}
	for k, a := range dialOnlyAllowed {
		if _, ok := found[k]; !ok {
			bad = append(bad, fmt.Sprintf("%s: listed (%s) and no longer found — remove the entry, or the scan has gone blind", k, a.why))
		}
	}
	for k, want := range dialOnlyGuarded {
		if !guards[k] {
			bad = append(bad, fmt.Sprintf("%s no longer names %s: the funnel or a floor lost its dial-only check", k, want))
		}
	}
	if len(bad) > 0 {
		sort.Strings(bad)
		t.Fatalf("%d dial-only funnel finding(s):\n  %s", len(bad), strings.Join(bad, "\n  "))
	}
	t.Logf("%d files; %d session-opening sites, all behind the funnel or listed; %d guards present", files, len(found), len(guards))
}
