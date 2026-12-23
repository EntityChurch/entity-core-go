package validate

import "testing"

// TestConnectParamsFormatRowAgainstThisTree drives -L L1 on the connect path
// (§4.7 step 1a, -L Am. 1 §9.2) against a peer built from this tree.
func TestConnectParamsFormatRowAgainstThisTree(t *testing.T) {
	_, client, ctx := post084Peer(t)
	r := NewCheckRunner(catFormatAgility)
	runConnectParamsFormatRow(ctx, r, client)
	res := r.Results()
	if len(res) != 1 {
		t.Fatalf("%d rows ran, want 1", len(res))
	}
	if c := res[0]; c.Severity != Pass {
		t.Fatalf("%s: %s: %s", c.Name, c.Severity, c.Message)
	} else {
		t.Log(c.Message)
	}
}
