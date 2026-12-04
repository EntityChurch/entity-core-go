package protocol

import (
	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// ingestPeerRevocations is S-9's acceptance rule (core rev 5): a
// system/peer/revocation in any envelope's `included` — including one whose
// request is then refused — whose signature's signer is the revoked key, and
// verifies against it, is accepted from anyone. A thief can only destroy a
// key with it, never extend one.
//
// What is kept is decided by the authority the key holds HERE, because a
// revocation exists to cancel authority and identities are free:
//
//   - the key holds authority a fresh identity does not get
//     (capability.KeyHoldsAuthority — a policy or deny entry, a stored link)
//     → bound in the grow-only subtree;
//   - the revocation arrives beside a chain rooted here that verifies here,
//     names the key, and whose root grantee is operator-chosen → bound,
//     charged to that grantee's quota (S-7's durable-write bound, rev 7);
//   - otherwise (the floor, a session, a record, a floor-rooted chain) → the
//     bounded cache, which is bound if the key gains authority while cached.
//
// Either way every session with the key ends. Anything that does not verify is
// ignored — the request it rode is decided on its own.
func (d *Dispatcher) ingestPeerRevocations(included map[hash.Hash]entity.Entity) {
	for revHash, revEnt := range included {
		if revEnt.Type != types.TypePeerRevocation || revEnt.ContentHash != revHash {
			continue
		}
		var rd types.PeerRevocationData
		if ecf.Decode(revEnt.Data, &rd) != nil || rd.Peer.IsZero() {
			continue
		}
		sigEnt, ok := selfRevocationSignature(revHash, rd.Peer, included)
		if !ok {
			continue
		}
		if capability.KeyRevoked(d.Store, d.LocationIndex, d.peerRevocationCache(), rd.Peer, nil) {
			continue // already revoked here, bound or cached
		}
		rev := capability.CachedRevocation{Revocation: revEnt, Signature: sigEnt, Peer: included[rd.Peer]}
		bind := capability.KeyHoldsAuthority(d.Store, d.LocationIndex, rd.Peer)
		if !bind {
			// Core rev 7 S-9 tier 2: beside a chain rooted here whose root
			// grantee is operator-chosen → bound, charged to that grantee. A
			// floor-rooted chain is tier 3, the cache.
			if chainTarget, ok := d.presentedChainNaming(rd.Peer, included); ok {
				if payer, chosen := d.chainPayer(chainTarget, included); chosen {
					bind = d.quotaCharge(payer, 1)
				}
			}
		}
		if !bind {
			// Cached, not bound — and still a revocation: a key revoked
			// mid-session authenticates nothing more on that session than on a
			// new one, so its sessions end as a bound one's do.
			d.peerRevocationCache().Add(rd.Peer, rev)
			d.debugf("S-9: cached a verified revocation of a key that holds no authority here: %s", rd.Peer)
			if d.OnKeyRevoked != nil {
				d.OnKeyRevoked(rd.Peer)
			}
			continue
		}
		if capability.BindPeerRevocation(d.Store, d.LocationIndex, string(d.LocalPeerID), rev) && d.OnKeyRevoked != nil {
			d.OnKeyRevoked(rd.Peer)
		}
	}
}

// presentedChainNaming finds a capability in `included` whose chain verifies
// to this peer (signature and root — VerifyChainForRevoke; a revocation
// cancels authority whether or not the chain has expired) and has a link
// granted or held by peer. It returns that capability, the chain's leaf.
func (d *Dispatcher) presentedChainNaming(peer hash.Hash, included map[hash.Hash]entity.Entity) (entity.Entity, bool) {
	for h, e := range included {
		if e.Type != types.TypeCapToken || e.ContentHash != h {
			continue
		}
		chain, err := capability.CollectAuthorityChain(e, capability.IncludedResolver(included))
		if err != nil {
			continue
		}
		named := false
		for _, link := range chain {
			if capability.LinkNamesKey(link, peer) {
				named = true
				break
			}
		}
		if named && capability.VerifyChainForRevoke(e, included, d.LocalPeerID) == nil {
			return e, true
		}
	}
	return entity.Entity{}, false
}

// selfRevocationSignature: the revoked key's system/peer is in `included` and
// keyed by its content hash, and a system/signature in `included` over revHash
// by that key verifies against it; that signature is returned.
func selfRevocationSignature(revHash, peer hash.Hash, included map[hash.Hash]entity.Entity) (entity.Entity, bool) {
	peerEnt, ok := included[peer]
	if !ok || peerEnt.Type != types.TypePeer || peerEnt.ContentHash != peer {
		return entity.Entity{}, false
	}
	pd, err := types.PeerDataFromEntity(peerEnt)
	if err != nil {
		return entity.Entity{}, false
	}
	kt, ok := pd.KeyTypeByte()
	if !ok {
		return entity.Entity{}, false
	}
	for _, e := range included {
		if e.Type != types.TypeSignature {
			continue
		}
		sd, err := types.SignatureDataFromEntity(e)
		if err != nil || sd.Target != revHash || sd.Signer != peer {
			continue
		}
		if crypto.Verify(kt, pd.PublicKey, revHash.Bytes(), sd.Signature) {
			return e, true
		}
	}
	return entity.Entity{}, false
}
