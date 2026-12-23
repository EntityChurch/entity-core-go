package validate

import "testing"

// TestParamsFormatRowsAgainstThisTree drives -L L1's two rows against a peer
// built from this tree.
func TestParamsFormatRowsAgainstThisTree(t *testing.T) {
	_, client, ctx := post084Peer(t)
	r := NewCheckRunner(catFormatAgility)
	runParamsFormatRows(ctx, r, client)
	res := r.Results()
	if len(res) != 2 {
		t.Fatalf("%d rows ran, want 2", len(res))
	}
	for _, c := range res {
		if c.Severity != Pass {
			t.Errorf("%s: %s: %s", c.Name, c.Severity, c.Message)
		}
	}
}
