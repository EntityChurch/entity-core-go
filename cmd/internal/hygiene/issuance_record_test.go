package hygiene

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Core -K (§5.1, §5.5): every presentable root this peer signs is recorded
// before it leaves, and root trust reads the record at the issuer. These two
// gates keep both halves from being missed at a new site: the first by the
// mint inventory (mintSites.recorded), the second by every chain check made
// against the local peer.

// recordWrite is what writing an issuance record looks like at a site.
var recordWrite = regexp.MustCompile(`(RecordIssuance|recordIssuance)\(|IssuancePathFor\(`)

// TestEveryRootMintSiteWritesItsIssuanceRecord fails when a mint site the
// inventory says mints a presentable root names a file that writes no record.
func TestEveryRootMintSiteWritesItsIssuanceRecord(t *testing.T) {
	root := repoRoot(t)
	var bad []string
	roots := 0
	for site, m := range mintSites {
		for _, f := range m.recorded {
			roots++
			b, err := os.ReadFile(filepath.Join(root, f))
			if err != nil {
				bad = append(bad, site+": names "+f+", which does not read: "+err.Error())
				continue
			}
			if !recordWrite.Match(stripComments(b)) {
				bad = append(bad, site+": names "+f+" as where its root's issuance record is written, and it writes none (-K K3)")
			}
		}
	}
	// Fail closed on its own inputs: eight record sites in eight root mint
	// sites. Nine until 2026-11-24, when the dialer's two reciprocal-grant
	// sites (connection.go, session_conn.go) became one, handshakeGrantFor in
	// reciprocal_grant.go, under core -P.
	if roots < 8 {
		t.Fatalf("only %d record sites named (8 when written) — mintSites.recorded is not being read", roots)
	}
	sort.Strings(bad)
	if len(bad) > 0 {
		t.Fatalf("%d root mint site(s) without an issuance record:\n  %s", len(bad), strings.Join(bad, "\n  "))
	}
}

// chainCheck is a chain verification call outside the capability package,
// through whatever name the file imports core/capability under
// (imports_test.go; until 2026-12-09 the spelling `capability.` only).
const chainCheck = `(VerifyChain|VerifyChainStructure)\b`

// rootTrustRelaxed are the files whose chain checks are NOT made against the
// local peer, so the record is not theirs to read (-K §3.2 "Who reads it").
var rootTrustRelaxed = map[string]string{
	"core/protocol/outbound_authz.go": "the sender's presented-authority check of a root the TARGET signed (§1.4 PD-2, -I): the record is the target's, read on arrival",
}

// recordReadByCaller are files whose chain check returns its verdict to one
// caller that reads the record right after it: the file named.
var recordReadByCaller = map[string]string{
	"core/protocol/auth.go": "core/protocol/execute.go", // verifyRequest; the wire entry's verify closure reads it
}

// TestEveryLocalChainCheckReadsTheIssuanceRecord fails on a file in peer code
// that verifies a chain without also reading the issuance record, unless the
// file is listed as one whose chain is rooted elsewhere.
func TestEveryLocalChainCheckReadsTheIssuanceRecord(t *testing.T) {
	root := repoRoot(t)
	checks, files := 0, 0
	var bad []string
	for _, top := range []string{"core", "ext"} {
		_ = filepath.WalkDir(filepath.Join(root, top), func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			rel, _ := filepath.Rel(root, p)
			rel = filepath.ToSlash(rel)
			if strings.HasPrefix(rel, "core/capability/") || strings.HasPrefix(rel, "core/internal/") {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			re := qualifiedRef(importNamesOf(t, p, b, "core/capability"), chainCheck)
			if re == nil {
				return nil
			}
			code := stripComments(b)
			n := len(re.FindAll(code, -1))
			if n == 0 {
				return nil
			}
			checks += n
			files++
			if _, relaxed := rootTrustRelaxed[rel]; relaxed {
				return nil
			}
			if reader, ok := recordReadByCaller[rel]; ok {
				rb, err := os.ReadFile(filepath.Join(root, reader))
				if err != nil || !strings.Contains(string(stripComments(rb)), "capability.IssuedHere(") {
					bad = append(bad, rel+": its record is said to be read by "+reader+", which does not call capability.IssuedHere")
				}
				return nil
			}
			if got := strings.Count(string(code), "IssuedHere("); got < n {
				bad = append(bad, rel+": verifies a chain against the local peer and does not read the issuance record (capability.IssuedHere, -K K2)")
			}
			return nil
		})
	}
	// Fail closed on its own inputs: five checks in four files when written.
	if checks < 4 {
		t.Fatalf("found only %d chain checks — the scan is not seeing the tree", checks)
	}
	for f := range rootTrustRelaxed {
		if _, err := os.Stat(filepath.Join(root, f)); err != nil {
			bad = append(bad, f+": listed as root-trust-relaxed and does not exist — remove it")
		}
	}
	sort.Strings(bad)
	if len(bad) > 0 {
		t.Fatalf("%d chain check(s) without the record:\n  %s", len(bad), strings.Join(bad, "\n  "))
	}
	t.Logf("%d chain checks in %d files", checks, files)
}

// stripComments drops // line comments so a mention in prose is not a call.
func stripComments(b []byte) []byte {
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "//") {
			continue
		}
		out = append(out, line)
	}
	return []byte(strings.Join(out, "\n"))
}
