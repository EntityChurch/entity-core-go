package validate

import "testing"

// TestResumeDraftRowsAgainstThisTree drives the resume draft's rows
// (RESUME-BOUNDS-1, -2, RESUME-MERGE-1, RESUME-DELIVER-1) and §3.7's
// path_required against a peer built from this tree; each must PASS.
func TestResumeDraftRowsAgainstThisTree(t *testing.T) {
	client, ctx := computePeer(t)
	r := NewCheckRunner(catContinuations)
	for _, fixture := range []string{"inbox_handler_present", "continuation_handler_present"} {
		r.Declare(fixture, "fixture")
		r.Run(fixture, func() CheckOutcome { return PassCheck("fixture") })
	}
	runResumeDraftRows(ctx, r, client)
	n := 0
	for _, c := range r.Results() {
		if c.Name == "inbox_handler_present" || c.Name == "continuation_handler_present" {
			continue
		}
		n++
		t.Logf("%s: %s", c.Name, c.Message)
		if c.Severity != Pass {
			t.Errorf("%s: %s: %s", c.Name, c.Severity, c.Message)
		}
	}
	if n != 5 {
		t.Fatalf("%d rows ran, want 5", n)
	}
}
