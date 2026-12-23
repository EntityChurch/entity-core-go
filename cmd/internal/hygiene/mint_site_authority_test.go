package hygiene

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// granterMint is the construction of a capability's granter — every place
// this peer authors a token, root or link — through whatever name the file
// imports core/types under (imports_test.go; until 2026-12-09 the spelling
// `types.` only).
const granterMint = `(SingleSigGranter|MultiSigGranter)\(`

// mintSites is every file in peer code (core, ext) that mints a token, with
// how many sites it holds and what authorizes what it mints.
//
// Core post-0.8.3.25 rev 12 S-15: whenever a peer creates or signs authority
// because a caller asked, what it grants is a subset of the caller's presented
// capability. The peer's own acts (startup, local configuration, handlers it
// registers itself, the handshake from its own policy) are not at a caller's
// request. So each site answers: at whose request, and bounded by what?
//
// A site that mints at a caller's request names the TEST that refuses a mint
// beyond the caller — not a sentence. This list used to carry reasons only,
// and one of them ("issued only to a controller whose certificate verifies")
// was wrong for a revision because nothing exercised it (3f7b24e). A reason
// is a claim; a named test that exists, and that goes red when the bound is
// removed, is the check. `owed` marks a caller-requested site with no bound
// built yet.
var mintSites = map[string]struct {
	sites     int
	authority string
	caller    bool   // mints at a caller's request
	test      string // the test that refuses a mint beyond the caller
	owed      bool   // caller-requested and unbounded: S-15 unbuilt here
	// recorded is where a site that mints a presentable ROOT writes its
	// issuance record (core -K K3, §5.1) — the files, this one or the
	// callers that send what it builds. Empty means the site mints no
	// presentable root (a child, a handler grant, a zero-granter seed), and
	// the reason is in authority.
	recorded []string
}{
	"core/protocol/connect.go":       {1, "handshake: the granter's own policy (floor ∪ entry)", false, "", false, []string{"core/protocol/connect.go"}},
	"core/protocol/reentry_grant.go": {1, "§6.5 (b) reciprocal: the same policy assembly as the handshake", false, "", false, []string{"core/peer/reciprocal_grant.go"}},
	"core/protocol/deliver_token.go": {1, "CONTINUATION §3.6a deliver_to, chosen by the installer or the resumer: bounded by that caller at install (boundDeliverToByInstaller) and at resume (boundDeliverTo under the resumer's presented capability, before the delete; TestResumeMintsItsDeliverTokenBeforeTheDelete_R4); lifetime the dispatch window. One site, two roads to it: the dispatcher at dispatch, and HandlerContext.MintDeliverToken ahead of the dispatch (a resume, CONTINUATION §3.7 R4), which mints exactly what the dispatch would and is presented only when it is (isTheTokenWeWouldMint). A new road to it needs its own bound (AUDIT-2026-11-12-a F-1)", true, "TestGA5_DeliverToBeyondTheInstallerIsRefused", false, []string{"core/protocol/deliver_token.go"}},
	"core/protocol/execute.go":       {1, "SeedHandlersFromRegistry: test-context grant seeding (zero granter, never verified)", false, "", false, nil},
	"core/peer/peer.go":              {1, "compiled handler self-grants: the peer's own handlers, scope from code. Recorded (-K): ext/network presents one to this peer", false, "", false, []string{"core/peer/peer.go"}},
	"core/capability/mint.go":        {1, "MintReattenuated: a parent is required, so it attenuates a link the caller holds", false, "", false, nil},
	"ext/capability/handler.go":      {2, "request: within the caller's capability and its policy entry (§6.2 steps 3–4); delegate: same-peer, a parent the caller holds", true, "TestRequestMintIsJudgedInTheFrameItsGrantWasWrittenIn", false, []string{"ext/capability/handler.go"}},
	"ext/handlers/handler.go":        {1, "register: within the registrant's presented capability", true, "TestRegisterIsBoundedByTheCaller", false, nil},
	"ext/identity/configure.go":      {1, "controller cap: within the configure caller's capability; L0 Startup is the operator's act", true, "TestConfigureControllerGrantsAreBoundedByTheCaller", false, []string{"ext/identity/granted_caps.go"}},
	"ext/network/wiring.go":          {1, "maintain-peer (a caller): self→self, stored, no expiry, fixed scope system/inbox receive on the peer's own on-* path. No core mint covers it; routed to arch (go -12-f R3)", true, "", true, []string{"ext/network/wiring.go"}},
	"ext/role/helpers.go":            {1, "role-derived root: RL2 attenuates the assigner's capability (the companion reads it against S-15)", true, "TestSEC1_AssignRL2_MultiGrantPartialCoverage", false, []string{"ext/role/helpers.go"}},
	"ext/revision/apply.go":          {1, "a peer-root apply's standing capability (KEPT §3n.1): the peer's own act (PeerOwnAct: no capability, origin the peer), self→self, fixed scope system/tree put on the bindings of the one prefix applied, no expiry; it ends when the applying record does, and revoking it withdraws the completion", false, "", false, []string{"ext/revision/apply.go"}},
	"ext/revision/follow/follow.go":  {1, "a standing follow (REVISION §6.3): the embedder's own act on its own peer, no caller. Two roots, fixed scope: self→self install on the follow's inbox, pull and tree get/put on the followed prefix; self→remote inbox receive on that inbox", false, "", false, []string{"ext/revision/follow/follow.go"}},
}

// TestEveryMintSiteNamesItsAuthority fails on a mint site in peer code that is
// not in mintSites, or a count that moved.
func TestEveryMintSiteNamesItsAuthority(t *testing.T) {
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
			re := qualifiedRef(importNamesOf(t, p, b, "core/types"), granterMint)
			if re == nil {
				return nil
			}
			for _, line := range strings.Split(string(b), "\n") {
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "func ") {
					continue
				}
				found[rel] += len(re.FindAllString(line, -1))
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
		want, ok := mintSites[f]
		switch {
		case !ok:
			bad = append(bad, f+": an unclassified mint site — at whose request does it mint, and what bounds it (S-15)? Answer, then add it")
		case n != want.sites:
			bad = append(bad, f+": the mint count moved — ask the new site whose request it mints at and what bounds it, then update it")
		}
	}
	for f := range mintSites {
		if _, ok := found[f]; !ok {
			bad = append(bad, f+": listed but mints nothing now — remove it")
		}
	}
	sort.Strings(bad)
	if len(bad) > 0 {
		t.Fatalf("%d mint site(s) not classified for S-15:\n  %s", len(bad), strings.Join(bad, "\n  "))
	}
	// A caller-requested site names a test that exists; an owed one names none.
	tests := testFuncs(t, root)
	var owed []string
	for f, m := range mintSites {
		switch {
		case !m.caller && (m.test != "" || m.owed):
			bad = append(bad, f+": not at a caller's request, so it names no test and owes nothing")
		case m.caller && m.owed && m.test != "":
			bad = append(bad, f+": owed and naming a test — if the bound is built, clear owed")
		case m.caller && !m.owed && m.test == "":
			bad = append(bad, f+": mints at a caller's request and names no test that refuses a mint beyond the caller (S-15)")
		case m.caller && !m.owed && !tests[m.test]:
			bad = append(bad, f+": names "+m.test+", which is not a test function in core/, ext/ or cmd/")
		}
		if m.owed {
			owed = append(owed, f)
		}
	}
	sort.Strings(bad)
	if len(bad) > 0 {
		t.Fatalf("%d mint site(s) without a checked bound:\n  %s", len(bad), strings.Join(bad, "\n  "))
	}
	sort.Strings(owed)
	t.Logf("%d mint sites in %d files; every caller-requested one names a test, S-15 owed at %d: %s", total, len(found), len(owed), strings.Join(owed, ", "))
}

// testFuncs is every `func TestX(` name in a _test.go file under core/, ext/
// and cmd/ (the wire-driven proofs live in cmd/internal/interop). It fails the test when it finds fewer than a few hundred: a scan that
// sees nothing must not read as "every named test exists".
func testFuncs(t *testing.T, root string) map[string]bool {
	t.Helper()
	re := regexp.MustCompile(`(?m)^func (Test[A-Za-z0-9_]+)\(`)
	out := map[string]bool{}
	for _, top := range []string{"core", "ext", "cmd"} {
		_ = filepath.WalkDir(filepath.Join(root, top), func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, "_test.go") {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, m := range re.FindAllStringSubmatch(string(b), -1) {
				out[m[1]] = true
			}
			return nil
		})
	}
	if len(out) < 300 {
		t.Fatalf("found only %d test functions under core/ and ext/ — the scan is not seeing the tree", len(out))
	}
	return out
}

// nonceExempt lists mint sites that need no -K nonce, with the reason. Every
// other site in mintSites mints at runtime and draws one (core -K §3.4,
// Amendments 2–3).
var nonceExempt = map[string]string{
	"core/peer/peer.go":        "configured authority re-issued at every start (§3.4 MAY omit): a revoked one stays revoked until its configuration changes",
	"core/protocol/execute.go": "SeedHandlersFromRegistry: test-context seed, zero granter, never verified",
}

// TestEveryRuntimeMintSiteDrawsANonce: a runtime mint without a nonce
// reproduces a revoked token's bytes after a restart, or a same-millisecond
// twin (F280). Each site in mintSites that is not exempt must call
// NewNonce; a site the scan cannot read fails, never passes.
func TestEveryRuntimeMintSiteDrawsANonce(t *testing.T) {
	root := repoRoot(t)
	checked := 0
	for rel := range mintSites {
		if _, ok := nonceExempt[rel]; ok {
			continue
		}
		b, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatalf("mint site %s: %v", rel, err)
		}
		checked++
		if !strings.Contains(string(b), "NewNonce()") {
			t.Errorf("%s mints at runtime and never calls NewNonce (core -K §3.4); add it, or list the site in nonceExempt with its reason", rel)
		}
	}
	for rel := range nonceExempt {
		if _, ok := mintSites[rel]; !ok {
			t.Errorf("nonceExempt names %s, which is not a mint site", rel)
		}
	}
	if checked < 5 {
		t.Fatalf("checked %d runtime mint sites — the gate is not looking at the mint table", checked)
	}
}
