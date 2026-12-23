package validate

import "testing"

// TestExactSetOnRequestAgainstThisTree: go verifies a link's signature with
// §7.3's exact set, so each refusal is 403 capability_denied and each accept
// is served.
func TestExactSetOnRequestAgainstThisTree(t *testing.T) {
	_, client, _ := post084Peer(t)
	r := NewCheckRunner(catSecurity)
	runExactSetOnRequestRow(r, client)
	for _, c := range r.Results() {
		if c.Severity != Pass {
			t.Errorf("%s: %s: %s", c.Name, c.Severity, c.Message)
		} else {
			t.Log(c.Message)
		}
	}
}
