package validate

import (
	"strings"
	"testing"
)

func onlyFixture() *Report {
	r := &Report{}
	r.Add(CheckResult{Category: "convergence", Name: "role_a", Severity: Skip})
	r.Add(CheckResult{Category: "convergence", Name: "other", Severity: Fail})
	r.Add(CheckResult{Category: "tree", Name: "get", Severity: Pass})
	return r
}

func TestOnlyChecksKeepsExactlyTheSelected(t *testing.T) {
	r := onlyFixture()
	if err := r.OnlyChecks(map[string]bool{"convergence.role_a": true, "tree": true}); err != nil {
		t.Fatal(err)
	}
	if r.Summary.Total != 2 || r.Summary.Failed != 0 || r.Summary.Skipped != 1 || r.Summary.Passed != 1 {
		t.Fatalf("summary %+v, want the two selected checks only", r.Summary)
	}
}

// A selector that matches nothing must not shrink the scored set to a pass.
func TestOnlyChecksRefusesASelectorThatMatchesNothing(t *testing.T) {
	r := onlyFixture()
	err := r.OnlyChecks(map[string]bool{"convergence.role_a": true, "convergence.role_renamed": true})
	if err == nil || !strings.Contains(err.Error(), "convergence.role_renamed") {
		t.Fatalf("want an error naming the unmatched selector, got %v", err)
	}
}
