package quorum

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The code slot (core §3.3, companion DRAFT 14 item 47): every QUORUM emit
// carries a code QUORUM §6.6's table names or core's row for its status
// names; any other spelling is that status's default. Read from source, so
// a new site with a minted spelling goes red here, not on the wire.
var quorumCodes = map[int][]string{
	400: {"quorum_resolver_unavailable"},
	404: {"quorum_not_found"},
	409: {"quorum_chain_forked"},
}

// coreCodes is core §3.3's code set per status that a domain handler may
// emit: each row's default and its more-specific codes.
var coreCodes = map[int][]string{
	400: {"invalid_request", "invalid_path", "invalid_params", "unexpected_params", "path_required",
		"ambiguous_resource", "malformed_resource", "hash_mismatch", "unsupported_key_type"},
	403: {"capability_denied", "scope_exceeds_authority", "permission_denied"},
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

func TestQuorumEmitsOnlyItsCodeSlot(t *testing.T) {
	if bad := slotViolations(t, ".", quorumCodes, nil); len(bad) > 0 {
		t.Fatalf("QUORUM emits spellings no table names (they are their status's default):\n%s", strings.Join(bad, "\n"))
	}
}
