package capability

import (
	"container/list"
	"sync"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
)

// CachedRevocation is what the cache holds for one key: the verified
// revocation, the signature that verified it, and the key's system/peer —
// everything BindPeerRevocation needs if the key gains authority here while
// cached (core rev 5 S-9).
type CachedRevocation struct {
	Revocation entity.Entity
	Signature  entity.Entity
	Peer       entity.Entity
}

// DefaultPeerRevocationCacheSize is this peer's declared bound on revocations
// held for keys it does not know (core rev 4 S-9).
const DefaultPeerRevocationCacheSize = 4096

// PeerRevocationCache is S-9's bounded cache (core rev 5): a verified
// self-revocation of a key that holds only what any fresh identity gets here —
// the floor, a session, a record — is held here rather than bound, because
// identities are free and binding it would let any identity grow the store:
// open a session, revoke itself, repeat. It is consulted wherever the
// revocation subtree is (KeyRevoked), and bound if the key gains authority
// while cached. Dropping the oldest entry loses nothing a fresh identity could
// not already have here — true ONLY of such keys. Safe for concurrent use; a
// nil cache holds nothing.
type PeerRevocationCache struct {
	mu    sync.Mutex
	size  int
	order *list.List // of hash.Hash, oldest at front
	index map[hash.Hash]*list.Element
	held  map[hash.Hash]CachedRevocation
}

// NewPeerRevocationCache returns a cache holding at most size keys (<= 0 →
// DefaultPeerRevocationCacheSize).
func NewPeerRevocationCache(size int) *PeerRevocationCache {
	if size <= 0 {
		size = DefaultPeerRevocationCacheSize
	}
	return &PeerRevocationCache{size: size, order: list.New(), index: map[hash.Hash]*list.Element{}, held: map[hash.Hash]CachedRevocation{}}
}

// Has reports whether peer's revocation is held.
func (c *PeerRevocationCache) Has(peer hash.Hash) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.index[peer]
	return ok
}

// Add holds peer's verified revocation, evicting the oldest past the bound.
func (c *PeerRevocationCache) Add(peer hash.Hash, rev CachedRevocation) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.index[peer]; ok {
		return
	}
	c.index[peer] = c.order.PushBack(peer)
	c.held[peer] = rev
	for c.order.Len() > c.size {
		oldest := c.order.Front()
		c.order.Remove(oldest)
		delete(c.index, oldest.Value.(hash.Hash))
		delete(c.held, oldest.Value.(hash.Hash))
	}
}

// Get returns what is held for peer.
func (c *PeerRevocationCache) Get(peer hash.Hash) (CachedRevocation, bool) {
	if c == nil {
		return CachedRevocation{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	rev, ok := c.held[peer]
	return rev, ok
}

// Remove drops peer's entry — once its revocation has been bound.
func (c *PeerRevocationCache) Remove(peer hash.Hash) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.index[peer]; ok {
		c.order.Remove(el)
		delete(c.index, peer)
		delete(c.held, peer)
	}
}

// Len is the number of keys held.
func (c *PeerRevocationCache) Len() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.order.Len()
}
