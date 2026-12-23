package identity

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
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

// installOwnGrantUnwired binds this handler's own-code grant on a fixture
// with no authority wired (no identity, so OwnCodeContext verifies no
// signature, as dispatch skips it there too). For fixtures that exercise the
// sync hook's fail-closed unbind without a keypair: on a peer the grant is
// installed and signed at start.
func installOwnGrantUnwired(t testing.TB, cs store.ContentStore, li store.LocationIndex) {
	t.Helper()
	grant, err := types.CapabilityTokenData{Grants: OwnCodeScope()}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	cs.Put(grant)
	if err := li.Set(handler.GrantPath(handlerPattern), grant.ContentHash); err != nil {
		t.Fatal(err)
	}
}
