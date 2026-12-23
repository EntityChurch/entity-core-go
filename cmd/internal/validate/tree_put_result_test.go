package validate

import "testing"

// TestPutResultRowsAgainstThisTree drives -M M4's two rows against a peer
// built from this tree.
func TestPutResultRowsAgainstThisTree(t *testing.T) {
	_, client, ctx := post084Peer(t)
	res := runTreePutResult(ctx, client)
	if len(res) != 2 {
		t.Fatalf("%d rows ran, want 2", len(res))
	}
	for _, c := range res {
		if c.Severity != Pass {
			t.Errorf("%s: %s: %s", c.Name, c.Severity, c.Message)
		}
	}
}
