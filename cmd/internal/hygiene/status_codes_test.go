package hygiene

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// ENTITY-CORE-PROTOCOL §3.3 "Default-code force" (0.8.2.7, 0.8.2.9): an
// undefined `code` spelling is non-conformant and falls back to its status's
// default. PROPOSAL-POST-0.8.3.24 X-10 gives 401, 409, 429 and 503 the defaults
// they lacked — authentication_failed, conflict, rate_limited,
// service_unavailable. When X-10 landed, go emitted seven spellings no spec
// defines at those four statuses (authority_not_ready ×8, not_ready ×3,
// substrate_not_ready, unauthenticated ×2, already_exists ×2,
// already_registered, async_dispatch_overflow); renaming them fixed the
// instances, and this test is the sweep for the class.
//
// It scans every non-test .go file under core/, ext/ and cmd/ for a
// `<status>, "<code>"` pair at these four statuses — the literal form, and the
// form whose code is a named string constant (`409, types.RegistryErrNameTaken`),
// resolved through every `Name = "value"` declaration in the tree — and fails on
// a code not in `defined` below. A constant it cannot resolve is a failure, not
// a pass. Until 2026-10-06 the constant hop did not exist and this comment said
// every site was literal; fourteen were not, one of them undefined (rust's
// finding: a literal-only scan reads clean on a tree that emits the code).
//
// Still NOT seen, named so a clean run is not over-read: a code carried in a
// struct field with its status set elsewhere (ext/registry/localname), and a
// sentinel error mapped to a code by a switch (ext/registry/peerissued's
// manifest errors).
//
// Adding a code here needs its spec home, the same as adding it to a handler.
var definedStatusCodes = map[string][]string{
	"401": {
		"authentication_failed", // §3.3 default, §5.2a
		"identity_mismatch",     // §4.7
		"invalid_nonce",         // §4.7
		"unresolvable_grantee",  // §5.2
		"signature_invalid",     // EXTENSION-REGISTRY §6a.9 statuses table
		"peer_revoked",          // core post-0.8.3.25 rev 3 S-9 / Y-1 (the 401 row)
		"not_session_author",    // core post-0.8.3.25 rev 3 S-12 / Y-1 (the 401 row)
		"stale_request",         // core post-0.8.3.25 rev 3 S-5 / Y-1 (the 401 row)
	},
	"409": {
		"conflict",                       // §3.3 default (X-10)
		"duplicate_request_id",           // §3.3
		"path_exists",                    // §3.3
		"connection_already_established", // §4.7
		"connection_sequence_error",      // §4.7
		"hash_mismatch",                  // core + EXTENSION-TREE et al.
		"stale_expected_hash",            // EXTENSION-REVISION
		"active_branch",                  // EXTENSION-REVISION
		"tag_exists",                     // EXTENSION-REVISION
		"name_taken",                     // EXTENSION-REGISTRY §6a.9 statuses table
		"already_decided",                // EXTENSION-REGISTRY §6a.9.3
	},
	"429": {
		"rate_limited",    // §3.3 default (X-10)
		"bounds_exceeded", // core + EXTENSION-CONTINUATION
		"bucket_full",     // EXTENSION-SIGNALING
	},
	"503": {
		"service_unavailable",  // §3.3 default (X-10)
		"too_many_connections", // §4.10(c)
		"recv_timeout",         // §6.12
		"connection_broken",    // §6.12
		"blob_pending_sync",    // EXTENSION-CONTENT
	},
}

// heldStatusCodes are undefined spellings go still emits because the cohort
// splits on them and arch has been asked to name the code; renaming at one seat
// would only add a fourth spelling. Each entry names its open ask. Remove the
// entry when arch rules, and the test then forces the rename.
var heldStatusCodes = map[string]string{
	// REG-REGISTER-REPLAY-1 says "rejected" and names no code or status: go
	// 409 replay_detected, py 403 replay_detected, rust 409 replay.
	"409 replay_detected": "ROUTING-2026-10-06-a (arch), registry replay code",
}

var (
	statusCodeLiteral  = regexp.MustCompile(`\b(401|409|429|503),\s*"([a-z_]+)"`)
	statusCodeConstant = regexp.MustCompile(`\b(401|409|429|503),\s*(?:[a-z][a-z0-9]*\.)?([A-Z][A-Za-z0-9_]*)\s*[,)]`)
	stringConstDecl    = regexp.MustCompile(`(?m)^\s*([A-Z][A-Za-z0-9_]*)\s*(?:string\s*)?=\s*"([a-z_]+)"`)
)

func TestErrorCodesAtDefaultedStatusesAreDefined(t *testing.T) {
	root := repoRoot(t)
	allowed := map[string]bool{}
	for status, codes := range definedStatusCodes {
		for _, c := range codes {
			allowed[status+" "+c] = true
		}
	}

	// Pass 1: every exported string constant in the tree, so a site that names
	// its code through one can be resolved. A name declared twice with two
	// values is ambiguous and resolves to neither.
	consts := map[string]string{}
	ambiguous := map[string]bool{}
	var files []string
	for _, dir := range []string{"core", "ext", "cmd"} {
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
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			files = append(files, path)
			for _, m := range stringConstDecl.FindAllStringSubmatch(string(src), -1) {
				if v, ok := consts[m[1]]; ok && v != m[2] {
					ambiguous[m[1]] = true
				}
				consts[m[1]] = m[2]
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", base, err)
		}
	}

	// Pass 2: the emit sites. Comment lines are skipped — prose like
	// "the (401, X) pair" is not a site.
	sites, constSites := 0, 0
	var bad []string
	check := func(rel, status, code string) {
		key := status + " " + code
		if allowed[key] {
			return
		}
		if _, held := heldStatusCodes[key]; held {
			return
		}
		bad = append(bad, rel+": "+key)
	}
	for _, path := range files {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		rel, _ := filepath.Rel(root, path)
		for _, line := range strings.Split(string(src), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "//") {
				continue
			}
			for _, m := range statusCodeLiteral.FindAllStringSubmatch(line, -1) {
				sites++
				check(rel, m[1], m[2])
			}
			for _, m := range statusCodeConstant.FindAllStringSubmatch(line, -1) {
				sites++
				constSites++
				v, ok := consts[m[2]]
				if !ok || ambiguous[m[2]] {
					bad = append(bad, rel+": "+m[1]+" via "+m[2]+" — constant not resolvable to one string value, so the code cannot be checked")
					continue
				}
				check(rel, m[1], v)
			}
		}
	}

	// Fail closed on its own inputs: 55 sites matched when this was written.
	// A scan that finds almost none is a broken pattern or a moved tree, not a
	// clean one.
	if sites < 30 {
		t.Fatalf("matched only %d `<status>, \"<code>\"` sites (55 when written) — the scan is not seeing the tree", sites)
	}
	// The constant hop fails closed on its own inputs too: 14 constant sites
	// when it was added. Zero means the pattern or the tree moved, and the hop
	// would read clean while switched off.
	if constSites < 5 {
		t.Fatalf("matched only %d `<status>, <Constant>` sites (14 when written) — the constant hop is not seeing the tree", constSites)
	}
	if len(bad) > 0 {
		sort.Strings(bad)
		t.Fatalf("%d emit site(s) use a code no spec defines at its status (§3.3 Default-code force; X-10 defaults: 401 authentication_failed, 409 conflict, 429 rate_limited, 503 service_unavailable):\n  %s",
			len(bad), strings.Join(bad, "\n  "))
	}
	t.Logf("%d sites at 401/409/429/503 (%d through a constant), all defined or held", sites, constSites)
}
