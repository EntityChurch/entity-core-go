package protocol

import (
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

type revFixture struct {
	t       *testing.T
	local   crypto.Keypair
	localID entity.Entity
	cs      store.ContentStore
	li      store.LocationIndex
	d       *Dispatcher
	now     uint64
}

func newRevFixture(t *testing.T) *revFixture {
	local, _ := crypto.Generate()
	localID, _ := local.IdentityEntity()
	cs, li := store.NewMemoryContentStore(), store.NewMemoryLocationIndex()
	return &revFixture{t: t, local: local, localID: localID, cs: cs, li: li, now: uint64(time.Now().UnixMilli()),
		d: &Dispatcher{Store: cs, LocationIndex: li, LocalState: store.NewMemoryLocalState(), LocalPeerID: local.PeerID(), LocalIdentityHash: localID.ContentHash}}
}

// signedLink mints a link granted by kp and returns it with its signature.
func (f *revFixture) signedLink(kp crypto.Keypair, grantee hash.Hash, parent *hash.Hash, n uint64) (entity.Entity, entity.Entity) {
	id, _ := kp.IdentityEntity()
	l, err := types.CapabilityTokenData{Granter: types.SingleSigGranter(id.ContentHash), Grantee: grantee, Parent: parent, CreatedAt: f.now + n,
		Grants: []types.GrantEntry{{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}}}}.ToEntity()
	if err != nil {
		f.t.Fatal(err)
	}
	raw, err := ecf.Encode(types.SignatureData{Target: l.ContentHash, Signer: id.ContentHash, Algorithm: crypto.KeyTypeString(kp.KeyType), Signature: kp.Sign(l.ContentHash.Bytes())})
	if err != nil {
		f.t.Fatal(err)
	}
	sig, err := entity.NewEntity(types.TypeSignature, cbor.RawMessage(raw))
	if err != nil {
		f.t.Fatal(err)
	}
	return l, sig
}

// TestRevocationLifetimeKnown pins core rev 9 S-7's binding test: a record is
// bound only when its lifetime is known here — the revoke is this peer's own,
// or the target resolves, from `included` or the store, to a chain that
// verifies to this peer. A hash that resolves to nothing, or a chain rooted
// elsewhere, is 404 target_unresolved (rev 10).
func TestRevocationLifetimeKnown(t *testing.T) {
	f := newRevFixture(t)
	holder, _ := crypto.Generate()
	holderID, _ := holder.IdentityEntity()
	stranger, _ := crypto.Generate()
	strangerID, _ := stranger.IdentityEntity()
	root, rootSig := f.signedLink(f.local, holderID.ContentHash, nil, 0)
	rh := root.ContentHash
	leaf, leafSig := f.signedLink(holder, strangerID.ContentHash, &rh, 1)
	presented := map[hash.Hash]entity.Entity{
		root.ContentHash: root, rootSig.ContentHash: rootSig, leaf.ContentHash: leaf, leafSig.ContentHash: leafSig,
		f.localID.ContentHash: f.localID, holderID.ContentHash: holderID,
	}
	if !f.d.revocationLifetimeKnown(leaf.ContentHash, strangerID.ContentHash, presented) {
		t.Error("a presented chain that verifies here: the record's lifetime is known, so it is bound")
	}
	if f.d.revocationLifetimeKnown(leaf.ContentHash, strangerID.ContentHash, nil) {
		t.Error("an unresolvable target, not authored here: 404")
	}
	if !f.d.revocationLifetimeKnown(leaf.ContentHash, f.localID.ContentHash, nil) {
		t.Error("a revoke this peer authored is bound whatever it can resolve")
	}

	// The store holds the chain, bound with its signatures (rev 9 S-10): a
	// case-(a) revoke by hash alone is bound.
	for _, e := range []entity.Entity{root, rootSig, leaf, leafSig, f.localID, holderID} {
		_, _ = f.cs.Put(e)
	}
	_ = f.li.Set(types.InvariantSignaturePath(string(f.local.PeerID()), root.ContentHash), rootSig.ContentHash)
	_ = f.li.Set(types.InvariantSignaturePath(string(holder.PeerID()), leaf.ContentHash), leafSig.ContentHash)
	if !f.d.revocationLifetimeKnown(leaf.ContentHash, strangerID.ContentHash, nil) {
		t.Error("a target the store holds, with its bound signatures, verifies here: bound")
	}

	// A chain rooted at another peer never verifies here.
	other, _ := crypto.Generate()
	foreign, foreignSig := f.signedLink(other, holderID.ContentHash, nil, 2)
	otherID, _ := other.IdentityEntity()
	inc := map[hash.Hash]entity.Entity{foreign.ContentHash: foreign, foreignSig.ContentHash: foreignSig, otherID.ContentHash: otherID}
	if f.d.revocationLifetimeKnown(foreign.ContentHash, holderID.ContentHash, inc) {
		t.Error("a chain rooted elsewhere: its lifetime is not this peer's to know — 404")
	}
}
