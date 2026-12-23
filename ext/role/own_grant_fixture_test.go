package role

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/peer"
)

// installOwnGrant mints the grant this handler's own code writes under
// (core -C Am. 8 §14), as the peer does at start: a fixture on a bare store
// has none, and the handler's hooks would write nothing.
func installOwnGrant(t testing.TB, h *Handler) {
	t.Helper()
	h.mu.RLock()
	cs, li, kp, id := h.cs, h.li, h.keypair, h.identity
	h.mu.RUnlock()
	if cs == nil || li == nil || id.ContentHash.IsZero() {
		t.Fatal("installOwnGrant: wire SetupStore and SetupAuthority first")
	}
	if _, err := peer.InstallHandlerGrant(kp, id, cs, li, handlerPattern, OwnCodeScope()); err != nil {
		t.Fatal(err)
	}
}
