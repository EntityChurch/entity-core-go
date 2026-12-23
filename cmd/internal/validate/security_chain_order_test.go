package validate

import (
	"testing"
)

// TestExpiredPrecedesChainPassesAgainstThisTree: go's dispatch refuses an
// unrun author, then the deadline, then the chain, so each expired arm is 403
// request_expired and each live control its chain code.
func TestExpiredPrecedesChainPassesAgainstThisTree(t *testing.T) {
	_, client, _ := post084Peer(t)
	r := NewCheckRunner(catSecurity)
	declareExpiredChainOrderRow(r)
	runExpiredChainOrderRow(r, client)
	for _, c := range r.Results() {
		if c.Severity != Pass {
			t.Errorf("%s: %s: %s", c.Name, c.Severity, c.Message)
		} else {
			t.Log(c.Message)
		}
	}
}
