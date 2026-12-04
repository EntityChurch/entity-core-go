package relay

import (
	"strings"
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/protocol"
)

// TestWrapCarriedRefusesAnEXECUTEWithNoDeadline: a carried EXECUTE carries its
// own expires_at (EXTENSION-INBOX §2.4). The admitting peer refuses one without
// it, and that refusal goes to deliver_to, not to the carrier, so WrapCarried
// refuses it where its author can see. Mutation: drop the check → the first
// row wraps.
func TestWrapCarriedRefusesAnEXECUTEWithNoDeadline(t *testing.T) {
	kp, _ := crypto.Generate()
	id, _ := kp.IdentityEntity()
	wrapperExp := capability.FreshnessNow() + 60_000
	for _, r := range []struct {
		name  string
		exp   *uint64
		wraps bool
	}{
		{"no expires_at", nil, false},
		{"its own expires_at", protocol.RequestDeadline(capability.FreshnessNow()), true},
	} {
		t.Run(r.name, func(t *testing.T) {
			exec, err := protocol.CreateAuthenticatedExecute(kp, id, id, "wc-1", "entity://x/system/tree", "get", id, nil,
				&protocol.AsyncDelivery{ExpiresAt: r.exp})
			if err != nil {
				t.Fatal(err)
			}
			_, err = WrapCarried(kp, id, exec, wrapperExp)
			if r.wraps && err != nil {
				t.Fatalf("refused: %v", err)
			}
			if !r.wraps && (err == nil || !strings.Contains(err.Error(), "expires_at")) {
				t.Fatalf("got %v, want a refusal naming expires_at", err)
			}
		})
	}
}
