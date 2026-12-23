package compute

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// computeGrant installs COMPUTE's declared grant on a fixture store, signed as
// a peer installs it at start, and wires the engine to verify it: the
// engine's freeze writes under it (core -C Am. 8 §14), and a fixture without
// it freezes nothing.
func computeGrant(t testing.TB, e *Engine, cs store.ContentStore, li store.LocationIndex) {
	t.Helper()
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	id, err := kp.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := peer.InstallHandlerGrant(kp, id, cs, li, "system/compute", NewHandler(nil).Manifest().InternalScope); err != nil {
		t.Fatal(err)
	}
	e.SetOwnCodeIdentity(id.ContentHash)
}

// armSubgraph retains grant under the subgraph record's installation
// authority at its path, and marks the record written, as install does: the proof that install wrote the
// record (binding-admits Am. 7 §20.1), for a test that binds one by hand.
func armSubgraph(t testing.TB, cs store.ContentStore, local, qualifiedPath string, sg types.ComputeSubgraphData, grant hash.Hash) {
	t.Helper()
	abs := capability.Canonicalize(qualifiedPath, crypto.PeerID(local))
	if err := store.Retain(store.DurableContent(cs), grant, store.BoundEffect(abs, handler.InstallationAuthority(sg))); err != nil {
		t.Fatal(err)
	}
	// and marks the record as the one install wrote (binding-admission §24.1).
	ent, err := sg.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Retain(store.DurableContent(cs), ent.ContentHash, store.WrittenEffect(abs, ent.ContentHash)); err != nil {
		t.Fatal(err)
	}
}
