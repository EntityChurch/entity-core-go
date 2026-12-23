package hygiene

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// armedRecordLiteral matches the construction of a record whose binding arms
// authority only where a retention generation named by that record is held
// (binding-admits Am. 1 §4, Am. 7 §20.1; handler.BoundAuthority): a
// continuation, a join, a compute subgraph, a revision apply record, an
// IDENTITY peer_config (Am. 9 §22.2).
var armedRecordLiteral = regexp.MustCompile(`types\.(ContinuationData|ContinuationJoinData|ComputeSubgraphData|RevisionApplyingData|IdentityPeerConfigData)\{`)

// beginsGeneration is the call that makes a binding one its validating
// operation wrote.
var beginsGeneration = regexp.MustCompile(`\.BeginBoundRetention\(`)

// armedRecordElsewhere is every production file that builds such a record
// and does not begin its generation in the same file, with the road its
// record takes instead. A file that binds one without the generation writes a
// record its own engine will not arm: NETWORK did exactly that when the
// never-armed row landed at CONTINUATION (2026-12-10), and a dropped peer was
// never redialled. Only the full unit suite noticed.
var armedRecordElsewhere = map[string]string{
	"ext/continuation/advance.go":         "an in-memory dispatch descriptor for on_error, never bound",
	"ext/continuation/join_completion.go": "an in-memory dispatch descriptor built from the armed join, never bound",
	"ext/revision/follow/follow.go":       "bound through system/continuation install, which begins the generation",
	"ext/identity/handler.go":             "the zero value, for type reflection; no record is built",
	"ext/identity/lifecycle.go":           "the zero value a refused read returns; never bound",
}

// TestEveryArmedRecordWriterBeginsItsGeneration fails on a file under core/
// or ext/ that builds a continuation, join, compute subgraph or revision apply
// record without beginning its retention generation, unless it is listed in
// armedRecordElsewhere with the road its record takes.
func TestEveryArmedRecordWriterBeginsItsGeneration(t *testing.T) {
	root := repoRoot(t)
	scanned, begins := 0, 0
	var problems []string
	seen := map[string]bool{}
	for _, top := range []string{"core", "ext"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			scanned++
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if !armedRecordLiteral.Match(b) {
				return nil
			}
			rel, _ := filepath.Rel(root, p)
			rel = filepath.ToSlash(rel)
			seen[rel] = true
			if beginsGeneration.Match(b) {
				begins++
				return nil
			}
			if _, ok := armedRecordElsewhere[rel]; !ok {
				problems = append(problems, rel+": builds an armed record and begins no retention generation — "+
					"a binding of it arms nothing. Begin the generation where it binds (handler.BeginBoundRetention), "+
					"or list the road its record takes")
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", top, err)
		}
	}
	// Fail closed on its own input: a scan of nothing, or a pattern that no
	// longer matches the writers known to exist, is not a pass.
	if scanned < 100 {
		t.Fatalf("scanned only %d Go files under core/ and ext/ — the guard is not looking at the tree", scanned)
	}
	if begins < 4 {
		problems = append(problems, "found "+strconv.Itoa(begins)+" armed-record writers that begin a generation, want at least 4 "+
			"(compute, network, revision, identity): a writer lost its generation, or the pattern no longer matches")
	}
	for f := range armedRecordElsewhere {
		if !seen[f] {
			problems = append(problems, f+": listed but builds no armed record now — drop it from armedRecordElsewhere")
		}
	}
	sort.Strings(problems)
	if len(problems) > 0 {
		t.Fatalf("armed-record writers:\n  %s", strings.Join(problems, "\n  "))
	}
}
