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
// `<status>, "<code>"` pair at these statuses (and at 404, below) — the literal form, and the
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
// 404 since 2026-12-09. The four statuses above were scanned because X-10 had
// just given them defaults, but §3.3's default-code force binds at every
// status, and 404 has had one all along (handler_not_found). With 404 outside
// the scan, local/files emitted `404 no_root_mapping` — a spelling
// DOMAIN-LOCAL-FILES v1.4 withdrew, defined by no code set — at five sites,
// unseen (rust -09-e §2.3, py SA-PY-169). Widening it surfaced three more
// 404 spellings no spec defines; they are held below, not allowed.
//
// Still NOT scanned, named so a clean run is not over-read: 400, 403, 413,
// 500, 501, 502 — ~110 distinct spellings with no hand census yet.
//
// Adding a code here needs its spec home, the same as adding it to a handler.
var definedStatusCodes = map[string][]string{
	"404": {
		"handler_not_found",             // §3.3 default, §6.2
		"not_found",                     // §6.3 (tree put of an unbound path), EXTENSION-TREE
		"not_registered",                // §6.2 unregister
		"target_not_held",               // §6.2 keep
		"attestation_not_found",         // EXTENSION-IDENTITY
		"base_not_found",                // EXTENSION-REVISION
		"branch_not_found",              // EXTENSION-REVISION
		"no_conflict",                   // EXTENSION-REVISION
		"no_local_state",                // EXTENSION-REVISION
		"parent_not_found",              // EXTENSION-REVISION
		"resolved_not_found",            // EXTENSION-REVISION
		"tag_not_found",                 // EXTENSION-REVISION
		"version_not_found",             // EXTENSION-REVISION
		"chain_unreachable",             // EXTENSION-CONTINUATION, -SUBSCRIPTION, -COMPUTE
		"dispatch_capability_not_found", // EXTENSION-CONTINUATION
		"not_in_history",                // EXTENSION-HISTORY Appendix A
		"quorum_not_found",              // EXTENSION-QUORUM
		"role_not_found",                // EXTENSION-ROLE
		"snapshot_not_found",            // EXTENSION-TREE Appendix A
		"subscription_not_found",        // EXTENSION-SUBSCRIPTION
		"type_not_found",                // EXTENSION-TYPE
		"root_mapping_not_found",        // DOMAIN-LOCAL-FILES Appendix A (v1.4; `no_root_mapping` withdrawn)
		"file_not_found",                // DOMAIN-LOCAL-FILES Appendix A
		"directory_not_found",           // DOMAIN-LOCAL-FILES Appendix A
		"content_not_found",             // DOMAIN-LOCAL-FILES Appendix A
		"watcher_not_found",             // DOMAIN-LOCAL-FILES Appendix A
	},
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
		"shallow_history",                // EXTENSION-REVISION §3.3 (PROPOSAL-FOLLOWING-IS-FETCH-… R-3, §11.3; proposed, folds at 3.18)
		"derived_mismatch",               // EXTENSION-REVISION (PROPOSAL-EACH-FILE-IS-DECIDED-BY-ITS-OWN-WRITES-… DRAFT 2 §9.2; proposed, the per-file spike only)
		"input_gap",                      // EXTENSION-HOST-PROCESS §5.3 (the process draft names the code, not its status; 409 at go and rust, a reading routed to arch; proposed)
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

// localStatusCodes are go's own codes for go's own SDK-layer refusals: answered
// only to an in-process caller, never on the wire, and named nowhere in a spec
// because the spec left the feature to the host. Each names that ruling. An
// entry no site emits fails, as a held one does.
var localStatusCodes = map[string]string{
	// The dial-only option (core/handler's package doc): core 0.8.4.15 (-O)
	// removed open_connection_only and its row from §6.12 and left the mode,
	// and its code, to the host; arch B-505 places it among the SDK
	// conventions. A dispatch is marked only in process (a ctx is never built
	// from the wire), so the refusal reaches no wire caller.
	"503 no_open_connection": "go's SDK dial-only refusal (core 0.8.4.15 -O; arch B-505)",
}

// heldStatusCodes are undefined spellings go still emits because the cohort
// splits on them and arch has been asked to name the code; renaming at one seat
// would only add a fourth spelling. Each entry names its open ask. Remove the
// entry when arch rules, and the test then forces the rename.
var heldStatusCodes = map[string]string{
	// REG-REGISTER-REPLAY-1 says "rejected" and names no code or status: go
	// 409 replay_detected, py 403 replay_detected, rust 409 replay.
	"409 replay_detected": "ROUTING-2026-10-06-a (arch), registry replay code",

	// Surfaced 2026-12-09 when the scan widened to 404 (go -09-j §4): each
	// names a condition no spec code set gives a code. Arch ruled them in
	// -09-q §5: gaps in the spec text, filed as B-507, kept as they are until
	// the amendment names them. (A third, 404 since_not_found, left with TREE
	// extract's withdrawn `since`; TREE 4.19 §6.1.)
	"404 previous_not_found": "ext/attestation supersede: previous_hash not held, or not admitted (core §6.8: answered alike); EXTENSION-ATTESTATION names no code; undefined, filed (B-507)",
	"404 entity_not_found":   "ext/history rollback: target in history, bytes gone; EXTENSION-HISTORY Appendix A names no code; undefined, filed (B-507)",
}

var (
	statusCodeLiteral  = regexp.MustCompile(`\b(401|404|409|429|503),\s*"([a-z_]+)"`)
	statusCodeConstant = regexp.MustCompile(`\b(401|404|409|429|503),\s*(?:[a-z][a-z0-9]*\.)?([A-Z][A-Za-z0-9_]*)\s*[,)]`)
	statusCodeVariable = regexp.MustCompile(`\b(401|404|409|429|503),\s*([a-z][A-Za-z0-9_]*)\s*[,)]`)
	structStatusField  = regexp.MustCompile(`^\s*[sS]tatus:\s*(401|404|409|429|503),`)
	structCodeField    = regexp.MustCompile(`^\s*[cC]ode:\s*(?:"([a-z_]+)"|(?:[a-z][a-z0-9]*\.)?([A-Z][A-Za-z0-9_]*))\s*,`)
	variableStatusCall = regexp.MustCompile(`(NewErrorResponse|makeErrorResponse)\((?:[A-Za-z_.]+,\s*)?[a-z][A-Za-z0-9_.]*,\s*[a-z][A-Za-z0-9_.]*,`)
	stringConstDecl    = regexp.MustCompile(`(?m)^\s*([A-Z][A-Za-z0-9_]*)\s*(?:string\s*)?=\s*"([a-z_]+)"`)
)

// variableStatusSites are the emit sites whose status AND code are both
// variables, so no pattern here can check them; each was traced to its
// reachable pairs by hand (2026-10-08). The count per file is pinned: a new
// site fails until it is traced and the count moved.
var variableStatusSites = map[string]int{
	"core/protocol/execute.go":            4, // RequestStructureRefusal → 400 invalid_request; stepRefusal (RequestDeadlineRefusal) → 403 request_expired; refusalEnvelope and stepRefusal.response, which emit a stepRefusal for both dispatch roads — every one is a literal `&stepRefusal{<status>, "<code>", …}` this scan reads (resolutionRefusal 404 handler_not_found / 500 internal_error, handlerStep 403 permission_denied, noRunnableBody 501 unsupported_operation), plus the deadline's above. local.go's grant site moved into handlerStep 2026-12-09
	"ext/compute/engine.go":               1, // auditError: 400/403/404/500 only
	"ext/identity/configure.go":           1, // configureErr: 400/403/404/500 only; its 404s are quorum_not_found and binding_cert_not_found (EXTENSION-IDENTITY), re-traced 2026-12-09
	"ext/hostfilesystem/get_request.go":   1, // getRequestErr: 403 filesystem_refused, 409 hash_mismatch (TREE Appendix A, LOCAL-FILES v1.6 §3.5), 500 io_error/internal_error/storage_error only
	"ext/localfiles/get_request.go":       1, // the frozen copy of the line above (ext/localfiles/frozen.go)
	"ext/identity/ops.go":                 2, // lifecycleRefusal: 400 attestation_not_verified, 404 attestation_not_found only (companion DRAFT 15 items 52, 55)
	"ext/query/handler.go":                1, // errorResp: 400 only
	"ext/registry/peerissued/register.go": 6, // 401 signature_invalid, 409 replay_detected (held), 403, 400
	"ext/signaling/node/node.go":          1, // 413, 429 bucket_full, 400
	"ext/hostprocess/authority.go":        1, // refusal: a helper only; every caller passes a literal <status>, "<code>" pair this scan reads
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
	heldSeen := map[string]bool{}
	localSeen := map[string]bool{}
	check := func(rel, status, code string) {
		key := status + " " + code
		if allowed[key] {
			return
		}
		if _, local := localStatusCodes[key]; local {
			localSeen[key] = true
			return
		}
		if _, held := heldStatusCodes[key]; held {
			heldSeen[key] = true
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
		t.Fatalf("matched no `status: <401|404|409|429|503>` struct fields (1 when written) — the struct hop is not seeing the tree")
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
	// A held entry no site emits any more is an allowance nothing uses: it
	// would let the undefined code come back unnoticed. Remove it with the
	// last site.
	for key, why := range heldStatusCodes {
		if !heldSeen[key] {
			bad = append(bad, fmt.Sprintf("held %q is emitted nowhere now — remove the entry (%s)", key, why))
		}
	}
	for key, why := range localStatusCodes {
		if !localSeen[key] {
			bad = append(bad, fmt.Sprintf("local %q is emitted nowhere now — remove the entry (%s)", key, why))
		}
	}
	if len(bad) > 0 {
		sort.Strings(bad)
		t.Fatalf("%d emit site(s) use a code no spec defines at its status (§3.3 Default-code force; defaults: 401 authentication_failed, 404 handler_not_found, 409 conflict, 429 rate_limited, 503 service_unavailable):\n  %s",
			len(bad), strings.Join(bad, "\n  "))
	}
	t.Logf("%d sites at 401/404/409/429/503 (%d through a constant, %d struct literals), all defined or held; %d variable-status sites, all traced", sites, constSites, structSites, len(varStatus))
}

// TestTheDispatcherAnswers404OnlyAsHandlerNotFound: the dispatch roads own no
// domain. Every 404 they emit is §5.2's handler-resolution step, whose code is
// §3.3's 404 default, handler_not_found (§6.2); a 404 for a missing entity,
// binding or hash comes from inside a handler and carries that handler's code
// (core/protocol also holds handlers — signature_handler.go's 404
// target_not_held is one — so the package is not the unit). A dispatch road is
// a file in core/protocol that calls resolveHandler. The scan above cannot
// hold this line: `404 not_found` is a defined pair (EXTENSION-TREE), so it
// read clean while the local sub-dispatch road answered a path with no handler
// `404 not_found`, and while a dead arm answered a handler with no runnable
// body — §6.1's 501, after permission — `404 not_found` at resolution (both
// fixed 2026-12-09).
//
// It reads every such file for any 404 outside a comment and fails on a code
// other than handler_not_found, or on a 404 whose code it cannot read as a
// literal. It fails closed on its own inputs: both roads (handleExecute's and
// makeLocalExecute's files) must be found, and the resolution step's own site
// must be among the matches.
func TestTheDispatcherAnswers404OnlyAsHandlerNotFound(t *testing.T) {
	root := repoRoot(t)
	dir := filepath.Join(root, "core", "protocol")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v — the check would scan nothing", dir, err)
	}
	any404 := regexp.MustCompile(`\b404\b`)
	literal := regexp.MustCompile(`\b404,\s*"([a-z_]+)"`)
	var bad []string
	found, scanned := 0, 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if !strings.Contains(string(src), "resolveHandler(") {
			continue
		}
		scanned++
		for i, line := range strings.Split(string(src), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "//") || !any404.MatchString(line) {
				continue
			}
			// Strip a trailing comment; prose is not a site.
			if j := strings.Index(line, "//"); j >= 0 {
				line = line[:j]
			}
			if !any404.MatchString(line) {
				continue
			}
			m := literal.FindStringSubmatch(line)
			switch {
			case m == nil:
				bad = append(bad, fmt.Sprintf("core/protocol/%s:%d: a 404 whose code this check cannot read — name it as a literal `404, \"handler_not_found\"`", name, i+1))
			case m[1] != "handler_not_found":
				bad = append(bad, fmt.Sprintf("core/protocol/%s:%d: 404 %s — the dispatcher's only 404 is handler_not_found (§3.3, §6.2)", name, i+1, m[1]))
			default:
				found++
			}
		}
	}
	if scanned < 2 || found == 0 {
		t.Fatalf("scanned %d dispatch-road files in core/protocol (2 when written: execute.go, local.go) and matched %d `404, \"handler_not_found\"` sites — the resolution step's own site is not seen, so the check is not seeing the tree", scanned, found)
	}
	if len(bad) > 0 {
		sort.Strings(bad)
		t.Fatalf("%d dispatcher 404 site(s) other than handler_not_found:\n  %s", len(bad), strings.Join(bad, "\n  "))
	}
	t.Logf("%d files, %d dispatcher 404 sites, all handler_not_found", scanned, found)
}
