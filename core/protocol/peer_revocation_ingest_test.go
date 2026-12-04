package protocol

import (
	"encoding/hex"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// revocationOf builds key x's revocation signed by signer, as a carrier would
// put it in `included`.
func revocationOf(t *testing.T, x, signer crypto.Keypair) (hash.Hash, map[hash.Hash]entity.Entity) {
	t.Helper()
	xID, err := x.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	sID, err := signer.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	rev, err := types.PeerRevocationData{Peer: xID.ContentHash, RevokedAt: uint64(time.Now().UnixMilli())}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := types.SignatureData{Target: rev.ContentHash, Signer: sID.ContentHash, Algorithm: "ed25519", Signature: signer.Sign(rev.ContentHash.Bytes())}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return xID.ContentHash, map[hash.Hash]entity.Entity{xID.ContentHash: xID, sID.ContentHash: sID, rev.ContentHash: rev, sig.ContentHash: sig}
}

// TestIngestPeerRevocation_S9Rev5 pins core rev 5 S-9's acceptance rule: a
// verified self-revocation from any envelope is bound only for a key holding
// authority here, held in the bounded cache otherwise, ends the key's sessions
// either way, and is ignored when not signed by the key it revokes.
func TestIngestPeerRevocation_S9Rev5(t *testing.T) {
	local, _ := crypto.Generate()
	newD := func() (*Dispatcher, *[]hash.Hash) {
		var ended []hash.Hash
		d := &Dispatcher{Store: store.NewMemoryContentStore(), LocationIndex: store.NewMemoryLocationIndex(), LocalPeerID: local.PeerID(),
			PeerRevocations: capability.NewPeerRevocationCache(2)}
		d.OnKeyRevoked = func(p hash.Hash) { ended = append(ended, p) }
		return d, &ended
	}

	t.Run("no authority: cached, not bound, enforced, sessions end", func(t *testing.T) {
		d, ended := newD()
		x, _ := crypto.Generate()
		peer, inc := revocationOf(t, x, x)
		d.ingestPeerRevocations(inc)
		if d.LocationIndex.Has(types.PeerRevocationPath(peer)) {
			t.Error("an unknown key's revocation was bound permanently — any caller could fill the subtree")
		}
		if !capability.KeyRevoked(d.Store, d.LocationIndex, d.peerRevocationCache(), peer, nil) {
			t.Error("a cached revocation must be enforced")
		}
		if len(*ended) != 1 || (*ended)[0] != peer {
			t.Errorf("a cached revocation still ends the key's sessions; OnKeyRevoked got %v", *ended)
		}
	})

	t.Run("authority (policy entry): bound, sessions end", func(t *testing.T) {
		d, ended := newD()
		x, _ := crypto.Generate()
		peer, inc := revocationOf(t, x, x)
		putPolicy(t, d, peer, []types.GrantEntry{{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}}})
		d.ingestPeerRevocations(inc)
		if !d.LocationIndex.Has(types.PeerRevocationPath(peer)) {
			t.Fatal("a known key's verified revocation must be bound")
		}
		if d.peerRevocationCache().Has(peer) {
			t.Error("a bound revocation need not also be cached")
		}
		if len(*ended) != 1 || (*ended)[0] != peer {
			t.Errorf("binding must end the key's sessions; OnKeyRevoked got %v", *ended)
		}
	})

	t.Run("a policy entry with empty grants names no one (rev 7): cached", func(t *testing.T) {
		d, _ := newD()
		x, _ := crypto.Generate()
		peer, inc := revocationOf(t, x, x)
		putPolicy(t, d, peer, []types.GrantEntry{})
		d.ingestPeerRevocations(inc)
		if d.LocationIndex.Has(types.PeerRevocationPath(peer)) {
			t.Error("an entry whose grants are empty confers nothing; the revocation must be cached, not bound")
		}
		if !d.peerRevocationCache().Has(peer) {
			t.Error("the revocation must be held in the cache")
		}
	})

	t.Run("a stored link: bound", func(t *testing.T) {
		d, _ := newD()
		x, _ := crypto.Generate()
		peer, inc := revocationOf(t, x, x)
		localID, _ := local.IdentityEntity()
		link, err := types.CapabilityTokenData{Granter: types.SingleSigGranter(localID.ContentHash), Grantee: peer, CreatedAt: 1}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.Store.Put(link); err != nil {
			t.Fatal(err)
		}
		if err := d.LocationIndex.Set(capability.CapabilityGrantsRoot+"/test/"+hex.EncodeToString(link.ContentHash.Bytes()), link.ContentHash); err != nil {
			t.Fatal(err)
		}
		d.ingestPeerRevocations(inc)
		if !d.LocationIndex.Has(types.PeerRevocationPath(peer)) {
			t.Error("a key holding a stored link holds authority here; its revocation must be bound")
		}
	})

	t.Run("a link in the content store only: cached", func(t *testing.T) {
		d, _ := newD()
		x, _ := crypto.Generate()
		peer, inc := revocationOf(t, x, x)
		localID, _ := local.IdentityEntity()
		link, _ := types.CapabilityTokenData{Granter: types.SingleSigGranter(localID.ContentHash), Grantee: peer, CreatedAt: 1}.ToEntity()
		_, _ = d.Store.Put(link)
		d.ingestPeerRevocations(inc)
		if d.LocationIndex.Has(types.PeerRevocationPath(peer)) {
			t.Error("presence in the content store is evidence any caller manufactures; it must not make a revocation permanent")
		}
	})

	t.Run("cached, then gains authority: bound", func(t *testing.T) {
		d, _ := newD()
		x, _ := crypto.Generate()
		peer, inc := revocationOf(t, x, x)
		d.ingestPeerRevocations(inc)
		hctx := &handler.HandlerContext{Store: d.Store, LocationIndex: d.LocationIndex, LocalPeerID: local.PeerID(), PeerRevocations: d.peerRevocationCache()}
		if _, err := hctx.TreeSet("system/capability/policy/"+hex.EncodeToString(peer.Bytes()), peer, "test"); err != nil {
			t.Fatal(err)
		}
		if !d.LocationIndex.Has(types.PeerRevocationPath(peer)) {
			t.Error("a cached revocation must be bound when its key gains authority (a policy entry)")
		}
		if d.peerRevocationCache().Has(peer) {
			t.Error("bound: the cache entry should be released")
		}
	})

	t.Run("signed by another key: ignored", func(t *testing.T) {
		d, ended := newD()
		x, _ := crypto.Generate()
		y, _ := crypto.Generate()
		peer, inc := revocationOf(t, x, y)
		d.ingestPeerRevocations(inc)
		if capability.KeyRevoked(d.Store, d.LocationIndex, d.peerRevocationCache(), peer, nil) || len(*ended) != 0 {
			t.Error("a revocation not signed by the key it revokes is not that key's statement")
		}
	})

	t.Run("cache is bounded", func(t *testing.T) {
		d, _ := newD()
		var peers []hash.Hash
		for i := 0; i < 3; i++ {
			x, _ := crypto.Generate()
			p, inc := revocationOf(t, x, x)
			d.ingestPeerRevocations(inc)
			peers = append(peers, p)
		}
		if n := d.peerRevocationCache().Len(); n != 2 {
			t.Errorf("cache holds %d, declared bound is 2", n)
		}
		if d.peerRevocationCache().Has(peers[0]) {
			t.Error("the oldest entry must be evicted past the bound")
		}
	})
}

// TestIngestPeerRevocation_BesideAChain_S9Rev5 pins core rev 5 S-9's second
// retention tier: a key that holds nothing here BUT is named by a chain
// rooted here, delivered beside its revocation, has that revocation bound —
// and charged to the chain's root grantee — so flooding the cache cannot
// revive a delegated key. A chain rooted elsewhere confers nothing.
func TestIngestPeerRevocation_BesideAChain_S9Rev5(t *testing.T) {
	local, _ := crypto.Generate()
	localID, _ := local.IdentityEntity()
	holder, _ := crypto.Generate()
	holderID, _ := holder.IdentityEntity()
	x, _ := crypto.Generate()
	peer, inc := revocationOf(t, x, x)
	now := uint64(time.Now().UnixMilli())
	exp := now + 3_600_000
	g := []types.GrantEntry{{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}, Resources: types.CapabilityScope{Include: []string{"/*/*"}}, Operations: types.CapabilityScope{Include: []string{"get"}}}}
	sign := func(kp crypto.Keypair, id, e entity.Entity) entity.Entity {
		s, err := types.SignatureData{Target: e.ContentHash, Signer: id.ContentHash, Algorithm: "ed25519", Signature: kp.Sign(e.ContentHash.Bytes())}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	root, _ := types.CapabilityTokenData{Grants: g, Granter: types.SingleSigGranter(localID.ContentHash), Grantee: holderID.ContentHash, CreatedAt: now - 1000, ExpiresAt: &exp}.ToEntity()
	rh := root.ContentHash
	link, _ := types.CapabilityTokenData{Grants: g, Granter: types.SingleSigGranter(holderID.ContentHash), Grantee: peer, Parent: &rh, CreatedAt: now - 500, ExpiresAt: &exp}.ToEntity()
	for _, e := range []entity.Entity{localID, holderID, root, sign(local, localID, root), link, sign(holder, holderID, link)} {
		inc[e.ContentHash] = e
	}

	// Core rev 7 (K-27): beside a FLOOR-rooted chain — its root grantee is no
	// one the operator chose — the revocation is the cache tier, not bound.
	floor := &Dispatcher{Store: store.NewMemoryContentStore(), LocationIndex: store.NewMemoryLocationIndex(), LocalPeerID: local.PeerID(),
		LocalIdentityHash: localID.ContentHash, PeerRevocations: capability.NewPeerRevocationCache(1)}
	floor.ingestPeerRevocations(inc)
	if floor.LocationIndex.Has(types.PeerRevocationPath(peer)) {
		t.Error("beside a floor-rooted chain the revocation must be held in the cache, not bound (rev 7)")
	}
	if !floor.peerRevocationCache().Has(peer) {
		t.Error("beside a floor-rooted chain the revocation must still be held, and enforced, in the cache")
	}

	d := &Dispatcher{Store: store.NewMemoryContentStore(), LocationIndex: store.NewMemoryLocationIndex(), LocalPeerID: local.PeerID(),
		LocalIdentityHash: localID.ContentHash, PeerRevocations: capability.NewPeerRevocationCache(1)}
	putPolicy(t, d, holderID.ContentHash, g)
	d.ingestPeerRevocations(inc)
	if !d.LocationIndex.Has(types.PeerRevocationPath(peer)) {
		t.Fatal("a revocation delivered beside a chain rooted here at an operator-chosen grantee that names the key must be bound")
	}
	// Flood the cache; the bound revocation must not depend on it.
	for i := 0; i < 3; i++ {
		y, _ := crypto.Generate()
		_, more := revocationOf(t, y, y)
		d.ingestPeerRevocations(more)
	}
	if !capability.KeyRevoked(d.Store, d.LocationIndex, d.peerRevocationCache(), peer, nil) {
		t.Error("the delegated key's revocation was lost to a cache flood")
	}

	// The same chain at a peer that did not root it confers nothing.
	other, _ := crypto.Generate()
	d2 := &Dispatcher{Store: store.NewMemoryContentStore(), LocationIndex: store.NewMemoryLocationIndex(), LocalPeerID: other.PeerID(),
		PeerRevocations: capability.NewPeerRevocationCache(4)}
	d2.ingestPeerRevocations(inc)
	if d2.LocationIndex.Has(types.PeerRevocationPath(peer)) {
		t.Error("a chain rooted elsewhere must not make a revocation permanent here")
	}
}

// putPolicy binds an exact-match policy entry for key with grants.
func putPolicy(t *testing.T, d *Dispatcher, key hash.Hash, grants []types.GrantEntry) {
	t.Helper()
	pattern := hex.EncodeToString(key.Bytes())
	e, err := types.CapabilityPolicyEntryData{PeerPattern: pattern, Grants: grants}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Store.Put(e); err != nil {
		t.Fatal(err)
	}
	if err := d.LocationIndex.Set("system/capability/policy/"+pattern, e.ContentHash); err != nil {
		t.Fatal(err)
	}
}
