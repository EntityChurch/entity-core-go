package hygiene

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// granterMint matches the construction of a capability's granter — every
// place this peer authors a token, root or link.
var granterMint = regexp.MustCompile(`types\.(SingleSigGranter|MultiSigGranter)\(`)

// seamRootMints is every file in peer code (core, ext) that mints a token,
// with how many sites it holds and why what it mints cannot name
// system/validate/ for a party the operator did not name.
//
// Core rev 10 §7, go's reading (c): a seam is reached only by a chain whose
// root names it. That makes every root this peer mints part of the gate. rust
// found the first open door (capability:request); go's sweep of this list
// found four more in its own tree (handler register, in-process sub-dispatch,
// the result deliver_token, role assign). A new mint site fails here until
// someone has asked that question about it.
var seamRootMints = map[string]struct {
	sites  int
	reason string
}{
	"core/protocol/connect.go":       {1, "handshake: floor and `default` pass through WithoutSeamNames; only an exact entry adds a seam"},
	"core/protocol/reentry_grant.go": {1, "§6.5 (b) reciprocal: mints AssembleInboundGrants' output, already stripped"},
	"core/protocol/deliver_token.go": {1, "CONTINUATION §3.6a: a seam handler is refused unless an exact entry names the servicer"},
	"core/protocol/execute.go":       {1, "SeedHandlersFromRegistry: test-context grant seeding (zero granter, never verified)"},
	"core/peer/peer.go":              {1, "compiled handler self-grants: scope from code; in-process sub-dispatch applies the seam gate"},
	"core/capability/mint.go":        {1, "MintReattenuated: a parent is required, so the root is someone else's"},
	"ext/capability/handler.go":      {2, "request strips unless an exact entry names the caller; delegate sets a parent"},
	"ext/handlers/handler.go":        {1, "register strips unless the registrant is this peer or exact-named"},
	"ext/identity/configure.go":      {1, "controller cap: on dispatch, seam names stripped unless author and controller are each this peer or exact-named (hctxWriter.controllerGrants); L0 Startup is the operator act"},
	"ext/network/wiring.go":          {1, "fixed scope: system/inbox receive"},
	"ext/role/helpers.go":            {1, "role-derived root strips unless author and grantee are each this peer or exact-named"},
}

// TestEveryRootMintIsClassifiedForTheSeams fails on a mint site in peer code
// that is not in seamRootMints, or a count that moved.
func TestEveryRootMintIsClassifiedForTheSeams(t *testing.T) {
	root := repoRoot(t)
	found := map[string]int{}
	for _, top := range []string{"core", "ext"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, p)
			rel = filepath.ToSlash(rel)
			if d.IsDir() {
				if rel == "core/internal/testutil" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, line := range strings.Split(string(b), "\n") {
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "func ") {
					continue
				}
				found[rel] += len(granterMint.FindAllString(line, -1))
			}
			if found[rel] == 0 {
				delete(found, rel)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", top, err)
		}
	}
	// Fail closed on its own inputs: 12 sites in 11 files when written.
	total := 0
	for _, n := range found {
		total += n
	}
	if total < 8 {
		t.Fatalf("matched only %d mint sites (12 when written) — the scan is not seeing the tree", total)
	}
	var bad []string
	for f, n := range found {
		want, ok := seamRootMints[f]
		switch {
		case !ok:
			bad = append(bad, f+": an unclassified mint site — can what it mints name system/validate/ for a party the operator did not name? Answer, then add it")
		case n != want.sites:
			bad = append(bad, f+": the mint count moved — re-ask the seam question for the new site, then update it")
		}
	}
	for f := range seamRootMints {
		if _, ok := found[f]; !ok {
			bad = append(bad, f+": listed but mints nothing now — remove it")
		}
	}
	sort.Strings(bad)
	if len(bad) > 0 {
		t.Fatalf("%d mint site(s) not classified for core rev 10 §7:\n  %s", len(bad), strings.Join(bad, "\n  "))
	}
	t.Logf("%d mint sites in %d files, each classified for the seams", total, len(found))
}
