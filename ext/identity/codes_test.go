package identity

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The code slot (core §3.3, companion DRAFT 14 item 47): IDENTITY's §6
// table gathers the codes its text names at a status and adds none; every
// other spelling is its status's default. Before 2026-11-03 go emitted ~25
// spellings at 400 alone. Read from source, so a new site with a minted
// spelling goes red here. The scanner is the same as ext/quorum's
// codes_test.go (a test file cannot be imported across packages).
var identityCodes = map[int][]string{
	400: {"invalid_mode_for_function", "invalid_target_mode", "not_publishable_kind",
		"binding_controller_not_live", "binding_cert_wrong_kind", "binding_missing_agent_cert",
		"binding_missing_handle_cert",
		// Companion DRAFT 15 item 52: a statement that does not verify.
		"attestation_not_verified"},
	403: {"scope_exceeds_authority"},
	// Item 53: configure's trusts_quorum resolving to no quorum is now a
	// row of IDENTITY's table, spelled as QUORUM §6.6 spells it.
	404: {"attestation_not_found", "binding_cert_not_found", "quorum_not_found"},
}

var configureErrRE = regexp.MustCompile(`code: (\d+), kind: "([a-z_]+)"`)

// coreCodes is core §3.3's code set per status that a domain handler may
// emit: each row's default and its more-specific codes.
var coreCodes = map[int][]string{
	400: {"invalid_request", "invalid_path", "invalid_params", "unexpected_params", "path_required",
		"ambiguous_resource", "malformed_resource", "hash_mismatch", "unsupported_key_type"},
	// capability_expired: core §3.3 request-time row, and §6.2 *Mints at a
	// caller's request* for a presented capability that has expired (B-7).
	403: {"capability_denied", "capability_expired", "scope_exceeds_authority", "permission_denied"},
	409: {"conflict", "path_exists"},
	500: {"internal_error", "io_error", "storage_error"},
	501: {"unsupported_operation"},
	503: {"service_unavailable"},
}

var emitRE = regexp.MustCompile(`NewErrorResponse\((\d+), "([a-z_]+)"`)

// slotViolations scans dir's non-test Go source for emits outside table ∪ core.
func slotViolations(t *testing.T, dir string, table map[int][]string, extra *regexp.Regexp) []string {
	t.Helper()
	allowed := func(status int, code string) bool {
		for _, set := range []map[int][]string{table, coreCodes} {
			for _, c := range set[status] {
				if c == code {
					return true
				}
			}
		}
		return false
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
	var bad []string
	scanned := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, re := range []*regexp.Regexp{emitRE, extra} {
			if re == nil {
				continue
			}
			for _, m := range re.FindAllStringSubmatch(string(src), -1) {
				scanned++
				var status int
				for _, c := range m[1] {
					status = status*10 + int(c-'0')
				}
				if !allowed(status, m[2]) {
					bad = append(bad, filepath.Base(f)+": "+m[1]+" "+m[2])
				}
			}
		}
	}
	if scanned == 0 {
		// Fail closed on our own input: a scan that found no emit at all
		// read the wrong directory, not a clean one.
		t.Fatalf("scanned no error emits under %s", dir)
	}
	return bad
}

func TestIdentityEmitsOnlyItsCodeSlot(t *testing.T) {
	if bad := slotViolations(t, ".", identityCodes, configureErrRE); len(bad) > 0 {
		t.Fatalf("IDENTITY emits spellings no table names (they are their status's default):\n%s", strings.Join(bad, "\n"))
	}
}
