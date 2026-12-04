package capability

import (
	"container/list"
	"sync"

	"go.entitychurch.org/entity-core-go/core/hash"
)

// DefaultMarkerCacheSize is this peer's declared bound on case-(b)
// revocations of floor-rooted chains held without being bound (core rev 7
// S-7).
const DefaultMarkerCacheSize = 4096

// MarkerCache is S-7's bounded cache for a chain whose root is floor-minted
// (core rev 7 R-2): such a chain makes no durable write, so a case-(b) revoke
// on it is held here, answered `cached: true`, and consulted wherever the
// marker subtree is (IsRevoked). Dropping the oldest entry loses nothing a
// fresh identity could not already have here, because a floor-rooted link
// confers only what any identity gets by authenticating — true ONLY of such
// chains. Safe for concurrent use; a nil cache holds nothing.
type MarkerCache struct {
	mu    sync.Mutex
	size  int
	order *list.List // of hash.Hash, oldest at front
	index map[hash.Hash]*list.Element
}

// NewMarkerCache returns a cache holding at most size tokens (<= 0 →
// DefaultMarkerCacheSize).
func NewMarkerCache(size int) *MarkerCache {
	if size <= 0 {
		size = DefaultMarkerCacheSize
	}
	return &MarkerCache{size: size, order: list.New(), index: map[hash.Hash]*list.Element{}}
}

// Add holds token's revocation, evicting the oldest past the bound. It
// reports whether the token was newly added.
func (c *MarkerCache) Add(token hash.Hash) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.index[token]; ok {
		return false
	}
	c.index[token] = c.order.PushBack(token)
	for c.order.Len() > c.size {
		oldest := c.order.Front()
		c.order.Remove(oldest)
		delete(c.index, oldest.Value.(hash.Hash))
	}
	return true
}

// Has reports whether token's revocation is held.
func (c *MarkerCache) Has(token hash.Hash) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.index[token]
	return ok
}
