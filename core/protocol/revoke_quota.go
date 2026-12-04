package protocol

import (
	"sync"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// DefaultRevokeQuota is this peer's declared bound, per root grantee, on the
// durable writes a chain rooted here makes possible (core rev 5 S-7) when
// Dispatcher.RevokeQuota is 0.
const DefaultRevokeQuota = 1024

// rootQuotaState counts every durable write a chain rooted at this peer makes
// possible — a case-(b) marker, a withdrawal, a peer revocation bound because
// a presented chain names its key — against that chain's ROOT LINK'S GRANTEE
// (core rev 5 S-7). A per-revoker count bounds nothing: one holder of a
// delegable capability mints links to fresh keys offline without limit, and
// each fresh key is a granter of its own children. Every chain rooted here
// starts with a link this peer granted to a grantee it chose, so that grantee
// is the one party every such write can be charged to. Past the quota: 429
// rate_limited; the remedy is the root link's own, by case (a), which no
// quota limits.
//
// The count is rebuilt from the markers and withdrawals on first use, so it
// survives a restart without a store of its own: the chain of each case-(b)
// target is put in the content store when it is charged (chargeChain), and
// the rebuild walks it there. A marker whose chain is not in the store is not
// counted on rebuild; a case-(a) marker whose chain is counts, which can only
// refuse earlier. A peer revocation bound for a presented chain is counted
// while the process lives and not on rebuild — its record does not name the
// chain.
type rootQuotaState struct {
	mu      sync.Mutex
	built   bool
	counts  map[hash.Hash]int
	charged map[string]struct{}
}

func (d *Dispatcher) rootQuota() *rootQuotaState {
	d.rqOnce.Do(func() {
		d.rq = &rootQuotaState{counts: map[hash.Hash]int{}, charged: map[string]struct{}{}}
	})
	return d.rq
}

func (d *Dispatcher) revokeQuotaLimit() int {
	if d.RevokeQuota > 0 {
		return d.RevokeQuota
	}
	return DefaultRevokeQuota
}

// chainRootGrantee resolves target's chain (included first, then the store)
// and returns its root link's grantee and the chain itself.
func chainRootGrantee(target entity.Entity, included map[hash.Hash]entity.Entity, cs store.ContentStore) (hash.Hash, []entity.Entity, bool) {
	resolve := func(h hash.Hash) (entity.Entity, bool) {
		if e, ok := included[h]; ok && e.ContentHash == h {
			return e, true
		}
		if cs != nil {
			return cs.Get(h)
		}
		return entity.Entity{}, false
	}
	chain, err := capability.CollectAuthorityChain(target, resolve)
	if err != nil || len(chain) == 0 {
		return hash.Hash{}, nil, false
	}
	root, err := types.CapabilityTokenDataFromEntity(chain[len(chain)-1])
	if err != nil || root.Grantee.IsZero() {
		return hash.Hash{}, nil, false
	}
	return root.Grantee, chain, true
}

// build counts every marker and withdrawal whose token's chain resolves in the
// store, once.
func (q *rootQuotaState) build(li store.LocationIndex, cs store.ContentStore) {
	if q.built {
		return
	}
	q.built = true
	count := func(path string, token hash.Hash) {
		tokEnt, ok := cs.Get(token)
		if !ok {
			return
		}
		if grantee, _, ok := chainRootGrantee(tokEnt, nil, cs); ok {
			q.counts[grantee]++
			q.charged[path] = struct{}{}
		}
	}
	for _, e := range li.List(capability.RevocationsRoot + "/") {
		if ent, ok := cs.Get(e.Hash); ok {
			var m types.CapabilityRevocationData
			if ecf.Decode(ent.Data, &m) == nil {
				count(e.Path, m.Token)
			}
		}
	}
	for _, e := range li.List(capability.WithdrawalsRoot + "/") {
		if ent, ok := cs.Get(e.Hash); ok {
			var w types.CapabilityWithdrawalData
			if ecf.Decode(ent.Data, &w) == nil {
				count(e.Path, w.Token)
			}
		}
	}
}

// chargeChain charges one durable write at path to the root grantee of
// target's chain, and reports whether it is within the quota. A path already
// bound, or already charged, writes nothing new and is admitted without
// counting (grow-only: the first record stands). A chain whose root cannot be
// resolved is refused — there is nobody to charge. On admission the chain is
// put in the content store so a rebuild can find its root.
func (d *Dispatcher) chargeChain(path string, target entity.Entity, included map[hash.Hash]entity.Entity) bool {
	q := d.rootQuota()
	q.mu.Lock()
	defer q.mu.Unlock()
	q.build(d.LocationIndex, d.Store)
	if _, done := q.charged[path]; done || d.LocationIndex.Has(path) {
		return true
	}
	grantee, chain, ok := chainRootGrantee(target, included, d.Store)
	if !ok {
		return false
	}
	if q.counts[grantee] >= d.revokeQuotaLimit() {
		return false
	}
	q.counts[grantee]++
	q.charged[path] = struct{}{}
	for _, link := range chain {
		_, _ = d.Store.Put(link)
	}
	return true
}

func (d *Dispatcher) peerRevocationCache() *capability.PeerRevocationCache {
	d.prOnce.Do(func() {
		if d.PeerRevocations == nil {
			d.PeerRevocations = capability.NewPeerRevocationCache(0)
		}
	})
	return d.PeerRevocations
}
