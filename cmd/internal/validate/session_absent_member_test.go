package validate

import "testing"

// TestAbsentRequiredMemberAgainstThisTree drives the row against an
// in-process session peer built from this tree.
func TestAbsentRequiredMemberAgainstThisTree(t *testing.T) {
	addr, _, _ := post084Peer(t)
	r := NewCheckRunner(catSessionLayer)
	declareAbsentRequiredMemberRow(r)
	runAbsentRequiredMemberRow(r, addr)
	for _, c := range r.Results() {
		if c.Severity != Pass {
			t.Errorf("%s: %s: %s", c.Name, c.Severity, c.Message)
		}
	}
}
