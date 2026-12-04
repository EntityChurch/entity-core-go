package validate

import (
	"strings"
	"testing"
	"testing/fstest"
)

func fakeValidator(checkA, checkB, helper string) fstest.MapFS {
	return fstest.MapFS{
		"a.go": {Data: []byte("package validate\n\nconst nameB = \"b_check\"\n\nfunc runA(r *CheckRunner) {\n\tr.Declare(\"a_check\", \"§1\")\n\t" + checkA + "\n}\n\nfunc runB(r *CheckRunner) {\n\tr.Declare(nameB, \"§2\")\n\t" + checkB + "\n}\n")},
		"h.go": {Data: []byte("package validate\n\nfunc helper() int { return " + helper + " }\n")},
	}
}

func digestOf(t *testing.T, fsys fstest.MapFS, checks ...CheckResult) string {
	t.Helper()
	d, _, err := computeCheckSetDigest(checks, buildAssertionIndex(fsys))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// TestCheckSetDigest_MovesWithWhatTheRunAsserts — GUIDE-CONFORMANCE rule 7:
// the digest is over the assertions in the run (count + content), not over
// names. It moves when an executed check's source changes and when shared
// code changes; it does not move when a check that did not run changes, or
// with the order or the outcome of results.
func TestCheckSetDigest_MovesWithWhatTheRunAsserts(t *testing.T) {
	a := CheckResult{Category: "cat", Name: "a_check", Severity: Pass}
	b := CheckResult{Category: "cat", Name: "b_check", Severity: Fail}
	base := digestOf(t, fakeValidator("_ = 1", "_ = 2", "1"), a)
	if !strings.HasPrefix(base, "sha256:") {
		t.Fatalf("digest %q", base)
	}
	if got := digestOf(t, fakeValidator("_ = 1", "_ = 2", "1"), a); got != base {
		t.Error("the same run and source must give the same digest")
	}
	if got := digestOf(t, fakeValidator("_ = 9", "_ = 2", "1"), a); got == base {
		t.Error("an executed check's assertion changed and the digest did not move")
	}
	if got := digestOf(t, fakeValidator("_ = 1", "_ = 2", "7"), a); got == base {
		t.Error("shared code changed and the digest did not move")
	}
	if got := digestOf(t, fakeValidator("_ = 1", "_ = 9", "1"), a); got != base {
		t.Error("a check that did not run changed and the digest moved")
	}
	both := digestOf(t, fakeValidator("_ = 1", "_ = 2", "1"), a, b)
	if both == base {
		t.Error("a second check ran and the digest did not move")
	}
	if got := digestOf(t, fakeValidator("_ = 1", "_ = 9", "1"), a, b); got == both {
		t.Error("a check declared through a constant name changed and the digest did not move")
	}
	b.Severity = Pass
	if got := digestOf(t, fakeValidator("_ = 1", "_ = 2", "1"), b, a); got != both {
		t.Error("the digest must not depend on result order or outcome")
	}
}

// TestCheckSetDigest_FailsClosedOnItsOwnInputs — an index that read nothing,
// found no declared check, or a run with no checks is UNAVAILABLE, never a
// digest.
func TestCheckSetDigest_FailsClosedOnItsOwnInputs(t *testing.T) {
	a := CheckResult{Category: "cat", Name: "a_check"}
	if _, _, err := computeCheckSetDigest([]CheckResult{a}, buildAssertionIndex(fstest.MapFS{})); err == nil {
		t.Error("an index over no files produced a digest")
	}
	noDecl := fstest.MapFS{"x.go": {Data: []byte("package validate\nfunc f() {}\n")}}
	if _, _, err := computeCheckSetDigest([]CheckResult{a}, buildAssertionIndex(noDecl)); err == nil {
		t.Error("an index with no declared checks produced a digest")
	}
	if _, _, err := computeCheckSetDigest(nil, buildAssertionIndex(fakeValidator("", "", "1"))); err == nil {
		t.Error("a run with no checks produced a digest")
	}
	r := &Report{Checks: []CheckResult{a}}
	r.CheckSetDigestError = "x"
	if line := r.checkSetLine(); !strings.Contains(line, "UNAVAILABLE") {
		t.Errorf("no digest printed %q", line)
	}
}

// TestCheckSetDigest_TheRealIndexReadsTheSuite — the embedded source of this
// package is read, and it attributes nearly every declared check. The floor
// is far below today's register (1597) and exists only to catch an index that
// silently stopped reading.
func TestCheckSetDigest_TheRealIndexReadsTheSuite(t *testing.T) {
	idx := loadAssertionIndex()
	if idx.err != nil {
		t.Fatal(idx.err)
	}
	if idx.files < 50 || len(idx.byName) < 1000 {
		t.Fatalf("index read %d files and %d declared checks: it is not reading the suite", idx.files, len(idx.byName))
	}
	t.Logf("%d files, %d declared check names", idx.files, len(idx.byName))
}
