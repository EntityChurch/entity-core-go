package hygiene

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// dialsAPeer is a tool constructing the validator's client, which dials a
// peer; turnsOnTheSession is the call that makes that client run the session
// over a named binding. Each is matched through whatever name the file
// imports cmd/internal/validate under (imports_test.go; until 2026-12-09 the
// spelling `validate.` only).
const (
	dialsAPeer        = `NewPeerClient(WithIdentity|WithKeypair)?\(`
	turnsOnTheSession = `UseChannel\(`
)

// TestEveryToolThatDialsRunsTheSession: a cmd/ tool that builds a
// validate.PeerClient must call validate.UseChannel somewhere in its package.
// Without it the client speaks the pre-session hello, which no peer answers
// since every peer runs the session — the tool fails against everything, or,
// worse, half-works: peer-manager's discovery recorded every rust and python
// peer_id as a placeholder that way, and passed it on as a peer_id, until
// 2026-10-15. 215befe gave the dialing tools the session default by hand and
// missed six; this is the check that sweep did not leave behind.
//
// Missing inputs are not a pass: finding no dialing tool at all fails, since
// it means the walk or the pattern stopped seeing them.
func TestEveryToolThatDialsRunsTheSession(t *testing.T) {
	root := filepath.Join(repoRoot(t), "cmd")
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	dialers := 0
	var bad []string
	for _, e := range entries {
		if !e.IsDir() || e.Name() == "internal" {
			continue
		}
		files, err := filepath.Glob(filepath.Join(root, e.Name(), "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		dials, session := false, false
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			names := importNamesOf(t, f, b, "cmd/internal/validate")
			if re := qualifiedRef(names, dialsAPeer); re != nil {
				dials = dials || re.Match(b)
			}
			if re := qualifiedRef(names, turnsOnTheSession); re != nil {
				session = session || re.Match(b)
			}
		}
		if dials {
			dialers++
			if !session {
				bad = append(bad, "cmd/"+e.Name())
			}
		}
	}
	if dialers == 0 {
		t.Fatal("found no cmd/ tool that builds a validate.PeerClient — the walk or the pattern is blind, not the tree clean")
	}
	sort.Strings(bad)
	for _, b := range bad {
		t.Errorf("%s builds a validate.PeerClient and never calls validate.UseChannel: it speaks the pre-session hello, which no peer answers", b)
	}
}
