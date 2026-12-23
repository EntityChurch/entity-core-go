package identity

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/store"
)

// unwiredPeer is the peer ID the in-process fixtures wire with
// (SetupStore(cs, li, "")): the namespace their peer_config's proof is named in.
var unwiredPeer crypto.PeerID

// bindConfiguredPeerConfig binds rec at peer_config as `configure` does,
// leaving its proof (binding-admits §22.2): for a fixture whose subject is
// not the configure road itself. A record bound with li.Set alone is a
// planted record and confers nothing (TestPeerConfigPlantedByPutConfersNothing).
func bindConfiguredPeerConfig(t testing.TB, cs store.ContentStore, li store.LocationIndex, self crypto.PeerID, rec entity.Entity) {
	t.Helper()
	if _, err := cs.Put(rec); err != nil {
		t.Fatal(err)
	}
	hctx := &handler.HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: self}
	r, err := hctx.BeginBoundRetention(identityPeerConfigPath, capability.PeerConfigAuthority(rec.ContentHash))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Retain(store.DurableContent(cs), rec.ContentHash, r.Effect()); err != nil {
		t.Fatal(err)
	}
	if err := li.Set(identityPeerConfigPath, rec.ContentHash); err != nil {
		t.Fatal(err)
	}
	if err := r.Bound(); err != nil {
		t.Fatal(err)
	}
}
