package validate

import "testing"

// TestVarintWireRowPassesAgainstThisTree: go refuses a ten-byte and a
// non-minimal format code as malformed and a nine-byte one as unsupported,
// at an included key, the capability member and a carried parent.
func TestVarintWireRowPassesAgainstThisTree(t *testing.T) {
	_, client, ctx := post084Peer(t)
	r := NewCheckRunner(catFormatAgility)
	runVarintWireRow(ctx, r, client)
	for _, c := range r.Results() {
		if c.Severity != Pass {
			t.Errorf("%s: %s: %s", c.Name, c.Severity, c.Message)
		}
	}
}
