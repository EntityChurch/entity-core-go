package httplive

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// TestClosureScope verifies the Amendment 10 served-set floor: a hash is in
// scope iff it is reachable from the published-root head (root entity,
// interior CHAMP nodes, leaf-bound values, plus the §5.2 signature pointer).
// Hashes outside the closure are not served — including ones in the same
// content-store but not bound under the head.
func TestClosureScope(t *testing.T) {
	f := newClosureFixture(t)

	// The local peer's signature over the head, at its invariant pointer, so
	// the closure also covers it.
	sigData := types.SignatureData{Target: f.head.ContentHash, Signer: f.identity.ContentHash, Algorithm: "ed25519", Signature: f.kp.Sign(f.head.ContentHash.Bytes())}
	sigEnt, err := sigData.ToEntity()
	if err != nil {
		t.Fatalf("signature ToEntity: %v", err)
	}
	f.bindSignature(t, sigEnt)

	check := f.checker(t)
	check("published-root head", f.head.ContentHash, true)
	check("trie root node", f.rootHash, true)
	check("leaf A", f.leafA, true)
	check("leaf B", f.leafB, true)
	check("signature", sigEnt.ContentHash, true)
	check("stranger (not reachable)", f.stranger, false)
	check("zero hash", hash.Hash{}, false)
}

// TestClosureScope_UnverifiedSignatureIsNotServed: what sits at the head's
// signature pointer is served only when it is the local peer's signature over
// the head. An entity there that is not — a covered write can put one
// (PROPOSAL-POST-0.8.3.30-C) — is not found, and never served as the
// manifest's signature.
func TestClosureScope_UnverifiedSignatureIsNotServed(t *testing.T) {
	f := newClosureFixture(t)
	junk := types.SignatureData{Target: f.head.ContentHash, Signer: f.identity.ContentHash, Algorithm: "ed25519", Signature: f.kp.Sign([]byte("not the head"))}
	junkEnt, err := junk.ToEntity()
	if err != nil {
		t.Fatalf("signature ToEntity: %v", err)
	}
	f.bindSignature(t, junkEnt)

	f.checker(t)("a signature at the pointer that does not verify", junkEnt.ContentHash, false)
}

type closureFixture struct {
	cs                     store.ContentStore
	li                     store.LocationIndex
	kp                     crypto.Keypair
	identity, head         entity.Entity
	rootHash, leafA, leafB hash.Hash
	stranger               hash.Hash
	peerID                 string
}

// newClosureFixture publishes a two-leaf trie under a real local identity.
func newClosureFixture(t *testing.T) *closureFixture {
	t.Helper()
	f := &closureFixture{cs: store.NewMemoryContentStore(), li: store.NewMemoryLocationIndex()}
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatalf("generate keypair: %v", err)
	}
	id, err := kp.IdentityEntity()
	if err != nil {
		t.Fatalf("identity entity: %v", err)
	}
	f.kp, f.identity, f.peerID = kp, id, string(kp.PeerID())
	mustPutEntity(t, f.cs, id)

	f.leafA = mustPutEntity(t, f.cs, mustNewEntity(t, "test/leaf", "a"))
	f.leafB = mustPutEntity(t, f.cs, mustNewEntity(t, "test/leaf", "b"))
	f.rootHash, err = tree.BuildTrie(f.cs, []tree.Binding{
		{Path: "a", Hash: f.leafA},
		{Path: "b", Hash: f.leafB},
	})
	if err != nil {
		t.Fatalf("BuildTrie: %v", err)
	}

	pr := types.PublishedRootData{PeerID: f.peerID, RootHash: f.rootHash, Seq: 1, PublishedAt: 1}
	f.head, err = pr.ToEntity()
	if err != nil {
		t.Fatalf("PublishedRoot ToEntity: %v", err)
	}
	mustPutEntity(t, f.cs, f.head)
	f.li.Set(types.PublishedRootStoragePath(), f.head.ContentHash)

	// An unrelated hash held by the content-store but NOT in the closure.
	f.stranger = mustPutEntity(t, f.cs, mustNewEntity(t, "test/leaf", "stranger"))
	return f
}

func (f *closureFixture) bindSignature(t *testing.T, sig entity.Entity) {
	t.Helper()
	mustPutEntity(t, f.cs, sig)
	f.li.Set(types.InvariantSignaturePath(f.peerID, f.head.ContentHash), sig.ContentHash)
}

func (f *closureFixture) checker(t *testing.T) func(string, hash.Hash, bool) {
	scope := &ClosureScope{Store: f.cs, Index: f.li, LocalPeerID: f.peerID}
	return func(name string, h hash.Hash, want bool) {
		t.Helper()
		got, err := scope.InScope(context.Background(), h)
		if err != nil {
			t.Fatalf("%s: InScope error: %v", name, err)
		}
		if got != want {
			t.Errorf("%s: InScope=%v, want %v", name, got, want)
		}
	}
}

func TestClosureScope_NothingPublished(t *testing.T) {
	cs := store.NewMemoryContentStore()
	li := store.NewMemoryLocationIndex()

	leaf := mustPutEntity(t, cs, mustNewEntity(t, "test/leaf", "leaf"))
	scope := &ClosureScope{
		Store:       cs,
		Index:       li,
		LocalPeerID: "peer-empty",
	}

	got, err := scope.InScope(context.Background(), leaf)
	if err != nil {
		t.Fatalf("InScope: %v", err)
	}
	if got {
		t.Errorf("expected nothing-published peer to serve nothing, but leaf was in scope")
	}
}

func mustPutEntity(t *testing.T, cs store.ContentStore, e entity.Entity) hash.Hash {
	t.Helper()
	if _, err := cs.Put(e); err != nil {
		t.Fatalf("Put entity: %v", err)
	}
	return e.ContentHash
}

func mustNewEntity(t *testing.T, typeName, payload string) entity.Entity {
	t.Helper()
	raw, err := ecf.Encode(payload)
	if err != nil {
		t.Fatalf("encode payload: %v", err)
	}
	e, err := entity.NewEntity(typeName, cbor.RawMessage(raw))
	if err != nil {
		t.Fatalf("NewEntity: %v", err)
	}
	return e
}
