package validate

import (
	"fmt"
	"testing"
)

// TestRevokeZeroSpellingsAgainstThisTree drives the row against an
// in-process peer built from this tree.
func TestRevokeZeroSpellingsAgainstThisTree(t *testing.T) {
	_, client, ctx := post084Peer(t)
	r := NewCheckRunner(catCapability)
	runRevokeZeroSpellingsRow(ctx, r, client, fmt.Sprintf("entity://%s/system/capability", client.RemotePeerID()))
	for _, c := range r.Results() {
		if c.Severity != Pass {
			t.Errorf("%s: %s: %s", c.Name, c.Severity, c.Message)
		}
	}
}

// TestRequestNeverMatchAgainstThisTree drives the */x mint row against an
// in-process peer built from this tree.
func TestRequestNeverMatchAgainstThisTree(t *testing.T) {
	_, client, ctx := post084Peer(t)
	r := NewCheckRunner(catCapability)
	runRequestNeverMatchRow(ctx, r, client, fmt.Sprintf("entity://%s/system/capability", client.RemotePeerID()))
	for _, c := range r.Results() {
		if c.Severity != Pass {
			t.Errorf("%s: %s: %s", c.Name, c.Severity, c.Message)
		}
	}
}
