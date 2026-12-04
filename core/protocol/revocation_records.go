package protocol

import (
	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// The S-7 durable-write rule (core rev 9, rev 10): a request causes a durable
// write only as its operation's own authorized effect, or as a record whose
// lifetime is bounded by the authority or request it records. A revocation is
// never refused for want of a budget, and the store is bounded by lifetime: a
// stranger's handshake capability expires, and a marker lives as long as its
// chain. A revoke whose lifetime cannot be known here is refused, not held.

// seamRootNamed reports whether target's chain, resolved from `included`
// (rehashed) then the store, has a root that names the seams
// (capability.RootNamesSeams). A chain that does not resolve is refused.
func (d *Dispatcher) seamRootNamed(target entity.Entity, included map[hash.Hash]entity.Entity) bool {
	chain, err := capability.CollectAuthorityChain(target, d.chainResolver(included))
	if err != nil || len(chain) == 0 {
		return false
	}
	root, err := types.CapabilityTokenDataFromEntity(chain[len(chain)-1])
	return err == nil && capability.RootNamesSeams(root)
}

// chainResolver resolves a link from `included` (bound to its content hash),
// then the store.
func (d *Dispatcher) chainResolver(included map[hash.Hash]entity.Entity) capability.EntityResolver {
	return func(h hash.Hash) (entity.Entity, bool) {
		if e, ok := included[h]; ok && e.ContentHash == h {
			return e, true
		}
		if d.Store != nil {
			return d.Store.Get(h)
		}
		return entity.Entity{}, false
	}
}

// revocationLifetimeKnown is core rev 9 S-7's binding test: a revocation
// record is bound in the grow-only subtree only when its lifetime is known
// here — the revoke is authored by this peer, or the target's chain verifies
// to this peer by signature and root. Case (b) always presents the chain;
// case (a) presents it in `included`, or the store holds it. Otherwise the
// revoke is 404 target_unresolved (core rev 10): a record of unknown lifetime
// would be one that never expires, nothing is recorded, and the revoker's
// remedy is to present the chain.
func (d *Dispatcher) revocationLifetimeKnown(target, author hash.Hash, included map[hash.Hash]entity.Entity) bool {
	if !author.IsZero() && author == d.LocalIdentityHash {
		return true
	}
	resolve := d.chainResolver(included)
	leaf, ok := resolve(target)
	if !ok || leaf.Type != types.TypeCapToken {
		return false
	}
	chain, err := capability.CollectAuthorityChain(leaf, resolve)
	if err != nil {
		return false
	}
	// VerifyChainForRevoke reads links and their signatures from one map, so
	// the chain found (store or included) and the signatures over each link
	// (included, then each link's bound slot) are gathered into one.
	bundle := make(map[hash.Hash]entity.Entity, len(included)+2*len(chain))
	for h, e := range included {
		bundle[h] = e
	}
	for _, link := range chain {
		bundle[link.ContentHash] = link
		d.addBoundLinkSignatures(bundle, link)
	}
	return capability.VerifyChainForRevoke(leaf, bundle, d.LocalPeerID) == nil
}

func (d *Dispatcher) peerRevocationCache() *capability.PeerRevocationCache {
	d.prOnce.Do(func() {
		if d.PeerRevocations == nil {
			d.PeerRevocations = capability.NewPeerRevocationCache(0)
		}
	})
	return d.PeerRevocations
}

// withdrawalLocal is what a withdrawal's acceptance needs from this peer
// (core rev 7 S-7): its identity, whether it holds a root's group, and
// whether it has signed a root in its own tree.
func (d *Dispatcher) withdrawalLocal() capability.WithdrawalLocal {
	return capability.WithdrawalLocal{
		PeerID:   d.LocalPeerID,
		Identity: d.LocalIdentityHash,
		GroupHeld: func(mg types.MultiGranter) bool {
			return capability.GroupHeld(d.LocationIndex, d.Store, mg)
		},
		SignedHere: func(root hash.Hash) bool {
			return capability.SignedByLocal(d.LocationIndex, d.Store, root, d.LocalIdentityHash)
		},
	}
}

// addBoundLinkSignatures adds to bundle what verifying link's signatures
// needs, read from this peer's own tree: each granter's system/peer and the
// signature bound at that granter's invariant-pointer slot over link. A link
// the store holds was bound with its signatures (rev 9 S-10), so a case-(a)
// revoke need not carry them.
func (d *Dispatcher) addBoundLinkSignatures(bundle map[hash.Hash]entity.Entity, link entity.Entity) {
	if d.Store == nil || d.LocationIndex == nil {
		return
	}
	data, err := types.CapabilityTokenDataFromEntity(link)
	if err != nil {
		return
	}
	var signers []hash.Hash
	if g, single := data.Granter.SingleHash(); single {
		signers = []hash.Hash{g}
	} else if mg, multi := data.Granter.Multi(); multi {
		signers = mg.Signers
	}
	for _, s := range signers {
		idEnt, ok := bundle[s]
		if !ok {
			if idEnt, ok = d.Store.Get(s); !ok {
				continue
			}
			bundle[s] = idEnt
		}
		pd, err := types.PeerDataFromEntity(idEnt)
		if err != nil {
			continue
		}
		kt, ok := pd.KeyTypeByte()
		if !ok {
			continue
		}
		pid, err := crypto.PeerIDFromPublicKey(pd.PublicKey, kt)
		if err != nil {
			continue
		}
		slots := []string{types.InvariantSignaturePath(string(pid), link.ContentHash)}
		if pid == d.LocalPeerID {
			slots = append(slots, types.LocalSignaturePath(link.ContentHash))
		}
		for _, slot := range slots {
			if sh, ok := d.LocationIndex.Get(slot); ok {
				if se, ok := d.Store.Get(sh); ok {
					bundle[se.ContentHash] = se
					break
				}
			}
		}
	}
}
