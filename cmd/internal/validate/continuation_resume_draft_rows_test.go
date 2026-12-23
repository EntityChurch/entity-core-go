package validate

import (
	"strings"
	"testing"

	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/ext/conformance"
)

// TestResumeDraftRowsAgainstThisTree drives the resume draft's rows
// (RESUME-BOUNDS-1, -2, RESUME-MERGE-1, RESUME-DELIVER-1, and Am. 1 §9.6's
// INSTALL-DELIVER-1, RESUME-CHAIN-1, RESUME-AUTHOR-1), go's deliver-token
// caveat row, and §3.7's path_required against a peer built from this tree.
// Each must PASS, except RESUME-AUTHOR-1, which is not applicable here: go
// registers no §3.9 suspension handler, and the row must say so by name.
func TestResumeDraftRowsAgainstThisTree(t *testing.T) {
	client, ctx := computePeer(t,
		peer.WithHandler(conformance.PatternEcho, conformance.NewEchoHandler()),
		peer.WithHandler(conformance.PatternDispatchOutbound, conformance.NewDispatchOutboundHandler()))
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
		t.Logf("%s: %s: %s", c.Name, c.Severity, c.Message)
		if c.Name == rowResumeAuthor1 {
			if c.Severity != Skip || !isNotApplicable(c) || !strings.Contains(c.Message, "suspension handler") {
				t.Errorf("%s: %s: %s — want not applicable, naming the absent suspension handler", c.Name, c.Severity, c.Message)
			}
			continue
		}
		if c.Severity != Pass {
			t.Errorf("%s: %s: %s", c.Name, c.Severity, c.Message)
		}
	}
	if n != 9 {
		t.Fatalf("%d rows ran, want 9", n)
	}
}
