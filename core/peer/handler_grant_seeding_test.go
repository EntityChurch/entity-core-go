package peer

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
)

// 0.8.3.13 / §6.8 / §6.9: createHandlerGrants seeds a grant for EVERY registered
// handler, including a custom non-ManifestProvider one (bareHandler here has no
// Manifest() — the shape of ext/signaling/node). Before this it skipped
// non-ManifestProviders, and such handlers dispatched only through the missing-grant
// fall-through in handleExecute / makeLocalExecute. That fall-through is now removed,
// so without this seeding a custom handler (e.g. the --signaling-node handler) would
// be refused 403 permission_denied at dispatch. This pins the seeding so the removal
// and the seeding can never drift apart.
func TestCreateHandlerGrants_SeedsNonManifestProviderHandler(t *testing.T) {
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	p, err := New(WithIdentity(kp), WithHandler("app/bare", bareHandler{}))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, ok := p.LocationIndex().Get("system/capability/grants/app/bare"); !ok {
		t.Fatal("no grant seeded for a non-ManifestProvider handler — removing the dispatch " +
			"fall-through (0.8.3.13) without seeding here would break every custom peer.WithHandler " +
			"handler, e.g. --signaling-node (§6.9)")
	}
}
