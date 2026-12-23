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

// markedRecordPackages are the extensions whose armed record's authority
// leaves out a field the handler itself rewrites (handler.ContinuationAuthority,
// InstallationAuthority, DeliveryAuthority): a decrement, a join's round, a
// freeze, a renewal. There the generation survives the handler's own rebind,
// so it cannot end the old record's proof; the written mark does
// (handler.BeginWrittenRecord, binding-admission §24.1). REVISION's apply
// record and IDENTITY's peer_config name the whole record and need none.
var markedRecordPackages = []string{"ext/continuation", "ext/compute", "ext/subscription", "ext/network"}

// armedRecordWrite is a binding these packages make from their own code.
var armedRecordWrite = regexp.MustCompile(`\.TreeSet\(|\bw\.Set\(`)

// notARecord names the writes in those packages that bind no armed record,
// by a token on the line: a §3.10 lost-error marker.
var notARecord = []string{"markerPath"}

// TestEveryOwnWriteOfAnArmedRecordMarksIt fails on a binding in a
// markedRecordPackages file whose function begins no written mark before it.
// Such a write either binds a record its own engine will not arm (the mark is
// what arms it), or, if the arming check were loosened to let it through,
// leaves the record it replaced armed: a put of the old bytes would re-arm a
// spent count, a fired round, a frozen installation or a renewed
// subscription. Go had the second before 2026-12-12: a continuation of two
// executions dispatched three times.
func TestEveryOwnWriteOfAnArmedRecordMarksIt(t *testing.T) {
	root := repoRoot(t)
	writes, marked := 0, 0
	var problems []string
	for _, pkg := range markedRecordPackages {
		ents, err := os.ReadDir(filepath.Join(root, pkg))
		if err != nil {
			t.Fatalf("read %s: %v", pkg, err)
		}
		for _, e := range ents {
			name := e.Name()
			if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			b, err := os.ReadFile(filepath.Join(root, pkg, name))
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(string(b), "\n")
			for i, l := range lines {
				if !armedRecordWrite.MatchString(l) {
					continue
				}
				writes++
				skip := false
				for _, tok := range notARecord {
					if strings.Contains(l, tok) {
						skip = true
					}
				}
				if skip {
					continue
				}
				found := false
				for j := i - 1; j >= 0 && !strings.HasPrefix(lines[j], "func "); j-- {
					if strings.Contains(lines[j], "BeginWrittenRecord") {
						found = true
						break
					}
				}
				if found {
					marked++
					continue
				}
				problems = append(problems, pkg+"/"+name+":"+strconv.Itoa(i+1)+": binds with no written mark begun before it in its function — "+
					"mark the record it binds (handler.BeginWrittenRecord, then Bound), or add the line's token to notARecord with the reason")
			}
		}
	}
	// Fail closed on its own input: the writes known to exist.
	if writes < 8 || marked < 6 {
		problems = append(problems, "found "+strconv.Itoa(writes)+" own writes and "+strconv.Itoa(marked)+" marked, want at least 8 and 6 "+
			"(continuation's bindOwn, compute's install and freeze, subscription's subscribe and renewal, network's maintain-peer): "+
			"the scan is not looking at them, or a writer lost its mark")
	}
	sort.Strings(problems)
	if len(problems) > 0 {
		t.Fatalf("own writes of armed records:\n  %s", strings.Join(problems, "\n  "))
	}
}
