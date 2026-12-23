package localfiles

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/store"
)

// filesOwnGrant installs LOCAL-FILES' declared grant on a fixture store, as a
// peer installs it at start, and names the local peer when no reverse write
// has: a watcher writes under that grant (core -C Am. 8 §14; DOMAIN-LOCAL-
// FILES §9), and a fixture without it writes nothing.
func filesOwnGrant(t testing.TB, h *Handler, cs store.ContentStore, li store.LocationIndex) {
	t.Helper()
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	id, err := kp.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := peer.InstallHandlerGrant(kp, id, cs, li, handlerPattern, testHandler(nil).Manifest().InternalScope); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	named := h.localNS != ""
	h.mu.Unlock()
	if !named {
		if err := h.SetLocalPeerID(kp.PeerID()); err != nil {
			t.Fatal(err)
		}
	}
}
