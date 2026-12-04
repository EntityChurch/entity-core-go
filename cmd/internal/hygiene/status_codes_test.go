package hygiene

import (
	"fmt"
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
// Two more hops since 2026-10-08 (rust's GO-4: a code a helper carries is a
// hop with no constant to follow): a struct literal whose `status:` field is
// one of the four and whose `code:` field follows within three lines
// (ext/registry/localname — it carried `409 bind_already_exists`, which no
// allowed entry named, unseen); and a fixed status beside a lowercase
// identifier (`429, code)`), which cannot be resolved and is a failure.
//
// Still NOT seen, named so a clean run is not over-read: a site where the
// STATUS is a variable too — `NewErrorResponse(status, code, …)` behind a
// helper or an error struct. Traced by hand on 2026-10-08 (compute engine,
// the dispatch gate's loadValidatedGrant, registry peerissued, identity
// configure, query, signaling node): every pair they can reach is defined or
// held. variableStatusSites below pins that set, so a new one is reviewed.
//
// Adding a code here needs its spec home, the same as adding it to a handler.
var definedStatusCodes = map[string][]string{
	"401": {
		"authentication_failed", // §3.3 default, §5.2a
		"identity_mismatch",     // §4.7
		"invalid_nonce",         // §4.7
		"unresolvable_grantee",  // §5.2
		"signature_invalid",     // EXTENSION-REGISTRY §6a.9 statuses table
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
		"bind_already_exists",            // EXTENSION-REGISTRY §6.5 (local-name, allow_supersede=false)
		"quorum_chain_forked",            // EXTENSION-QUORUM §6.6 (companion DRAFT 12 item 38; proposed, not yet folded)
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
		"once_record_full",     // carried-request DRAFT 2 §6 items 4–5 (proposed; not yet folded)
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
	statusCodeVariable = regexp.MustCompile(`\b(401|409|429|503),\s*([a-z][A-Za-z0-9_]*)\s*[,)]`)
	structStatusField  = regexp.MustCompile(`^\s*[sS]tatus:\s*(401|409|429|503),`)
	structCodeField    = regexp.MustCompile(`^\s*[cC]ode:\s*(?:"([a-z_]+)"|(?:[a-z][a-z0-9]*\.)?([A-Z][A-Za-z0-9_]*))\s*,`)
	variableStatusCall = regexp.MustCompile(`(NewErrorResponse|makeErrorResponse)\((?:[A-Za-z_.]+,\s*)?[a-z][A-Za-z0-9_.]*,\s*[a-z][A-Za-z0-9_.]*,`)
	stringConstDecl    = regexp.MustCompile(`(?m)^\s*([A-Z][A-Za-z0-9_]*)\s*(?:string\s*)?=\s*"([a-z_]+)"`)
)

// variableStatusSites are the emit sites whose status AND code are both
// variables, so no pattern here can check them; each was traced to its
// reachable pairs by hand (2026-10-08). The count per file is pinned: a new
// site fails until it is traced and the count moved.
var variableStatusSites = map[string]int{
	"core/protocol/execute.go":            6, // loadValidatedGrant → 403 permission_denied only; RequestStructureRefusal → 400 invalid_request; OnceStructuralRefusal (twice: every request, and a connect operation at §4.7 step 4) → 400 invalid_request; stepRefusal (RequestDeadlineRefusal) → 403 request_expired; onceStep → 501 once_unsupported, 409 duplicate_request_id, 503 once_record_full
	"core/protocol/local.go":              1, // same
	"ext/compute/engine.go":               1, // auditError: 400/403/404/500 only
	"ext/identity/configure.go":           1, // configureErr: 400/403/404/500 only
	"ext/localfiles/get_request.go":       1, // getRequestErr: 403 filesystem_refused, 409 hash_mismatch (TREE Appendix A, LOCAL-FILES v1.6 §3.5), 500 io_error/internal_error/storage_error only
	"ext/identity/ops.go":                 2, // lifecycleRefusal: 400 attestation_not_verified, 404 attestation_not_found only (companion DRAFT 15 items 52, 55)
	"ext/query/handler.go":                1, // errorResp: 400 only
	"ext/registry/peerissued/register.go": 6, // 401 signature_invalid, 409 replay_detected (held), 403, 400
	"ext/signaling/node/node.go":          1, // 413, 429 bucket_full, 400
}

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
	sites, constSites, structSites := 0, 0, 0
	varStatus := map[string]int{}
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
		lines := strings.Split(string(src), "\n")
		for i, line := range lines {
			if strings.HasPrefix(strings.TrimSpace(line), "//") {
				continue
			}
			if variableStatusCall.MatchString(line) {
				varStatus[filepath.ToSlash(rel)]++
			}
			for _, m := range statusCodeVariable.FindAllStringSubmatch(line, -1) {
				sites++
				bad = append(bad, rel+": "+m[1]+" via variable "+m[2]+" — a code in a variable cannot be checked; name it with a constant")
			}
			if m := structStatusField.FindStringSubmatch(line); m != nil {
				sites++
				structSites++
				found := false
				for j := i + 1; j < len(lines) && j <= i+3; j++ {
					c := structCodeField.FindStringSubmatch(lines[j])
					if c == nil {
						continue
					}
					found = true
					if c[1] != "" {
						check(rel, m[1], c[1])
					} else if v, ok := consts[c[2]]; ok && !ambiguous[c[2]] {
						check(rel, m[1], v)
					} else {
						bad = append(bad, rel+": "+m[1]+" via "+c[2]+" in a struct literal — constant not resolvable")
					}
					break
				}
				if !found {
					bad = append(bad, rel+": a `status: "+m[1]+"` struct field with no `code:` within three lines — the code cannot be checked")
				}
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
	// The struct-literal hop fails closed the same way: 1 site when added.
	if structSites < 1 {
		t.Fatalf("matched no `status: <401|409|429|503>` struct fields (1 when written) — the struct hop is not seeing the tree")
	}
	for f, n := range varStatus {
		if variableStatusSites[f] != n {
			bad = append(bad, fmt.Sprintf("%s: %d emit site(s) with a variable status and code, %d traced — trace the new pairs and move the count", f, n, variableStatusSites[f]))
		}
	}
	for f, n := range variableStatusSites {
		if _, ok := varStatus[f]; !ok {
			bad = append(bad, fmt.Sprintf("%s: %d traced variable-status site(s) no longer matched — the pattern or the file moved", f, n))
		}
	}
	if len(bad) > 0 {
		sort.Strings(bad)
		t.Fatalf("%d emit site(s) use a code no spec defines at its status (§3.3 Default-code force; X-10 defaults: 401 authentication_failed, 409 conflict, 429 rate_limited, 503 service_unavailable):\n  %s",
			len(bad), strings.Join(bad, "\n  "))
	}
	t.Logf("%d sites at 401/409/429/503 (%d through a constant, %d struct literals), all defined or held; %d variable-status sites, all traced", sites, constSites, structSites, len(varStatus))
}
