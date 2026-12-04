package hygiene

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// signatureAlgorithmFromType matches a SignatureData `Algorithm:` filled from
// an entity's `.Type` — the entity TYPE string ("system/peer"), not the key
// type ("ed25519") the field names.
var signatureAlgorithmFromType = regexp.MustCompile(`\bAlgorithm:\s+[A-Za-z_][A-Za-z0-9_.()]*\.Type\s*,`)

// TestNoSignatureAlgorithmFromEntityType sweeps the class. A
// system/signature's `algorithm` is its signer's key type; every signing site
// in core/ writes crypto.KeyTypeString(kp.KeyType). The registry issuer, its
// resolver tests, two registry CLIs and the peer-issued fixture generator wrote
// the signer identity entity's Type instead — "system/peer" — seven sites,
// found 2026-10-06 when core rev 3 S-10's verify-before-bind refused the
// issuer's own signatures (a verifier that checks the field rejects them).
// Test files are scanned too: a fixture in the wrong shape teaches the wrong
// shape.
func TestNoSignatureAlgorithmFromEntityType(t *testing.T) {
	root := repoRoot(t)
	var hits []string
	scanned := 0
	for _, top := range []string{"core", "ext", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(p, ".go") {
				return nil
			}
			scanned++
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, p)
			for i, line := range strings.Split(string(b), "\n") {
				if signatureAlgorithmFromType.MatchString(line) {
					hits = append(hits, filepath.ToSlash(rel)+":"+strconv.Itoa(i+1)+": "+strings.TrimSpace(line))
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", top, err)
		}
	}
	// Fail closed on its own input: a scan of nothing is not a pass.
	if scanned < 200 {
		t.Fatalf("scanned only %d Go files under core/, ext/ and cmd/ — the guard is not looking at the tree", scanned)
	}
	if len(hits) > 0 {
		t.Fatalf("a signature's algorithm is its signer's key type (crypto.KeyTypeString(kp.KeyType)), never an entity's Type:\n  %s",
			strings.Join(hits, "\n  "))
	}
}
