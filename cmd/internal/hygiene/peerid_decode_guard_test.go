package hygiene

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// successOnlyPeerIDCheck matches a peer-id decode whose check runs only on the
// success branch: `if dec, err := crypto.PeerID(x).Decode(); err == nil {`.
//
// Until 2026-10-06 go's hello and authenticate both had this shape: the §4.7
// step-7 / §4.6 step-0 refusals lived inside it, nothing refused on the failure
// branch, and a peer_id that did not decode — or was absent — got hello 200.
// Every probe in the set sent a value that DECODES, so the hole was invisible to
// the gate. The rule: a check gated on a successful decode must refuse when the
// decode fails. Ask §7.4's question with crypto.DecodesAsPeerID and refuse on
// false; never let the failure branch fall through to "no finding".
var successOnlyPeerIDCheck = regexp.MustCompile(`(PeerID\([^)]*\)|[pP]eer[iI][dD])\.Decode\(\);\s*\w*[eE]rr\s*==\s*nil`)

// successOnlyAllowed lists sites where falling through on a failed decode IS the
// specified behaviour, with the reason. Adding a line here is a spec claim.
var successOnlyAllowed = map[string]string{
	// §1.5 / §5.4: a first path segment that does not decode as a peer-id is not
	// a peer-id, and a key_type with no declared form is "left addressable" — the
	// guard refuses only a value that decodes in a declared-form key_type and is
	// not in that form.
	"core/store/store.go": "§5.4 validate_absolute_path: an undecodable first segment is addressable",
}

func TestNoPeerIDCheckRunsOnlyWhenDecodeSucceeds(t *testing.T) {
	root := repoRoot(t)
	scanned := 0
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
			for i, line := range strings.Split(string(b), "\n") {
				if successOnlyPeerIDCheck.MatchString(line) {
					if _, ok := successOnlyAllowed[rel]; ok {
						continue
					}
					hits = append(hits, rel+":"+strconv.Itoa(i+1)+": "+strings.TrimSpace(line))
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", top, err)
		}
	}
	// Fail closed on its own input: a scan of nothing is not a pass.
	if scanned < 100 {
		t.Fatalf("scanned only %d Go files under core/ and ext/ — the guard is not looking at the tree", scanned)
	}
	if len(hits) > 0 {
		t.Fatalf("peer-id check runs only on the decode-success branch (refuse on failure; use crypto.DecodesAsPeerID), or add the site to successOnlyAllowed with its spec reason:\n  %s",
			strings.Join(hits, "\n  "))
	}
}
