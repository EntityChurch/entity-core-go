package hygiene

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// extAroundTheGate are the two ways ext/ code reaches another peer with no
// outbound gate: the peer's raw remote send, which carries the session's
// authority and runs no §6.8 check.
var extAroundTheGate = regexp.MustCompile(`\.RemoteExecute(WithIncluded)?\(`)

// extPeerOwnAct marks a dispatch as the peer's own act, which no gate bounds.
var extPeerOwnAct = regexp.MustCompile(`PeerOwnAct:\s*true`)

// extPeerOwnActAllowed lists every ext/ function that dispatches as the peer's
// own act, with why that code is the host's and no handler's. Code a handler
// runs is that handler's, whether or not it dispatches (core -C Am. 8 §14), so
// a new site fails here until it shows it is not.
var extPeerOwnActAllowed = map[string]string{
	"ext/revision/follow/follow.go:Start": "an SDK convenience a host calls (REVISION §6.3): the subscribe is the host's act, no handler's operation",
	"ext/revision/follow/follow.go:Stop":  "the same follow's unsubscribe, by the host that started it",
	"ext/repos/act.go:exec":               "APP-CONVENTION-REPOS's SDK: the host holding a repository creates, commits and reads it (§5a composes revision and tree operations), and merges a version it built from a directory's base (Am. 8 §13e.1); no handler's operation calls it",
}

// TestExtNeverSendsAroundTheOutboundGate: ext/ reaches another peer only
// through a gate. A handler's own code sends through
// Dispatcher.OwnCodeRemoteExecute (its grant is the gate); a handler's
// operation through its context's Execute; the host's own act through
// DispatchLocalExecute, marked. Until 2026-12-11 NETWORK close, RELAY's remote
// resolver and REVISION's follow called peer.RemoteExecute and went out under
// the session's authority (arch -11-o G-11o-1). Tests are the host and are
// not scanned.
func TestExtNeverSendsAroundTheOutboundGate(t *testing.T) {
	root := repoRoot(t)
	funcName := regexp.MustCompile(`^func (\([^)]*\) )?(\w+)`)
	scanned := 0
	seen := map[string]bool{}
	var raw, own []string
	err := filepath.WalkDir(filepath.Join(root, "ext"), func(p string, d os.DirEntry, err error) error {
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
			code := line
			if j := strings.Index(code, "//"); j >= 0 {
				code = code[:j]
			}
			at := rel + " line " + strconv.Itoa(i+1) + ": " + strings.TrimSpace(line)
			if extAroundTheGate.MatchString(code) {
				raw = append(raw, at)
			}
			if extPeerOwnAct.MatchString(code) {
				key := rel + ":" + fn
				seen[key] = true
				if _, ok := extPeerOwnActAllowed[key]; !ok {
					own = append(own, at)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Fail closed on its own inputs: a walk that read nothing is a scan that
	// did not run, and the pattern must still find the send it forbids where
	// it is declared.
	if scanned == 0 {
		t.Fatal("scanned no ext/ files: the scan did not run")
	}
	decl, err := os.ReadFile(filepath.Join(root, "core", "peer", "remote.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`func \(p \*Peer\) RemoteExecute\(`).Match(decl) ||
		!regexp.MustCompile(`func \(p \*Peer\) RemoteExecuteWithIncluded\(`).Match(decl) {
		t.Fatal("core/peer/remote.go no longer declares peer.RemoteExecute / RemoteExecuteWithIncluded: re-point the pattern")
	}
	for _, call := range []string{`resp, err := p.RemoteExecute(ctx, uri, "get", params, nil)`, `r.peer.RemoteExecuteWithIncluded(ctx, uri, op, params, nil, extras)`} {
		if !extAroundTheGate.MatchString(call) {
			t.Fatalf("the pattern does not match the call it forbids: %s", call)
		}
	}
	var stale []string
	for k := range extPeerOwnActAllowed {
		if !seen[k] {
			stale = append(stale, k)
		}
	}
	sort.Strings(stale)
	if len(stale) > 0 {
		t.Errorf("allowlisted sites no longer dispatch as the peer's own act (remove them):\n  %s", strings.Join(stale, "\n  "))
	}
	if len(raw) > 0 {
		t.Errorf("ext/ sends to another peer around the outbound gate; use Dispatcher.OwnCodeRemoteExecute (own code) or the request's Execute (core §6.8, -C Am. 8 §14):\n  %s", strings.Join(raw, "\n  "))
	}
	if len(own) > 0 {
		t.Errorf("ext/ dispatches as the peer's own act outside the allowlist; code a handler runs is that handler's (-C Am. 8 §14), or list it with why it is the host's:\n  %s", strings.Join(own, "\n  "))
	}
	t.Logf("scanned %d ext/ files; %d own-act sites, all listed", scanned, len(seen))
}
