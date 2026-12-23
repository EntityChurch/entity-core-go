package validate

import "testing"

// TestResumeBoundsRowAgainstThisTree drives resume-request.bounds against a
// peer built from this tree.
func TestResumeBoundsRowAgainstThisTree(t *testing.T) {
	client, ctx := computePeer(t)
	r := NewCheckRunner(catContinuations)
	runResumeBoundsRow(ctx, r, client)
	res := r.Results()
	if len(res) != 1 {
		t.Fatalf("%d rows ran, want 1", len(res))
	}
	if res[0].Severity != Pass {
		t.Fatalf("%s: %s: %s", res[0].Name, res[0].Severity, res[0].Message)
	}
}
