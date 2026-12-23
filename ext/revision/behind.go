package revision

import (
	"container/heap"
	"sync"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Behind `since`, bounded by generation (A5).
//
// Behind `since` is every member of `since` and every version reachable from
// one by parent links (KEPT §3g.1; FOLLOWING §28.1). Computed whole, that is
// the caller's entire history on every fetch and every pull page, though a
// caller that is nearly current asks about a handful of versions. A version's
// generation (0 with no parent, else one more than its highest parent's) is
// lower than each of its descendants', so whether v is behind is decided by
// expanding the versions under `since` only while their generation is above
// v's: no path from a member down to v passes below it. No spec change: the
// generation is computed, never carried.
//
// A generation computed over a version's whole held history is a function of
// its hash, which names its parents' hashes and so its whole ancestry, so it
// is kept for the process. One computed past a parent not held counts held
// paths only and is kept for the one operation.

// genCache is the process's complete generations. Cleared whole when full: a
// cold entry is recomputed, never wrong.
var genCache = struct {
	sync.Mutex
	m map[hash.Hash]int
}{m: map[hash.Hash]int{}}

const genCacheCap = 1 << 20

func cachedGen(v hash.Hash) (int, bool) {
	genCache.Lock()
	defer genCache.Unlock()
	g, ok := genCache.m[v]
	return g, ok
}

func keepGen(v hash.Hash, g int) {
	genCache.Lock()
	defer genCache.Unlock()
	if len(genCache.m) >= genCacheCap {
		genCache.m = map[hash.Hash]int{}
	}
	genCache.m[v] = g
}

// gens is one operation's generations over cs.
type gens struct {
	cs      store.ContentStore
	g       map[hash.Hash]int
	partial map[hash.Hash]bool // computed past a parent not held
	missing map[hash.Hash]bool // not held
	loads   int                // version entries read, for the bound's row
}

func newGens(cs store.ContentStore) *gens {
	return &gens{cs: cs, g: map[hash.Hash]int{}, partial: map[hash.Hash]bool{}, missing: map[hash.Hash]bool{}}
}

func (x *gens) load(v hash.Hash) (types.RevisionEntryData, bool) {
	x.loads++
	return loadVersionFromStore(x.cs, v)
}

// of is v's generation; false where v is not held. Iterative, so a long
// history costs no stack.
func (x *gens) of(v hash.Hash) (int, bool) {
	if g, ok := x.g[v]; ok {
		return g, true
	}
	if x.missing[v] {
		return 0, false
	}
	if g, ok := cachedGen(v); ok && !mutGenUncached {
		x.g[v] = g
		return g, true
	}
	entries := map[hash.Hash]types.RevisionEntryData{}
	stack := []hash.Hash{v}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		if _, done := x.g[cur]; done || x.missing[cur] {
			stack = stack[:len(stack)-1]
			continue
		}
		if g, ok := cachedGen(cur); ok && !mutGenUncached {
			x.g[cur] = g
			stack = stack[:len(stack)-1]
			continue
		}
		e, seen := entries[cur]
		if !seen {
			var ok bool
			if e, ok = x.load(cur); !ok {
				x.missing[cur] = true
				stack = stack[:len(stack)-1]
				continue
			}
			entries[cur] = e
			pushed := false
			for _, p := range e.Parents {
				if _, done := x.g[p]; p.IsZero() || done || x.missing[p] {
					continue
				}
				if _, inProgress := entries[p]; inProgress {
					continue
				}
				stack = append(stack, p)
				pushed = true
			}
			if pushed {
				continue
			}
		}
		g, partial := 0, false
		for _, p := range e.Parents {
			if p.IsZero() {
				continue
			}
			pg, done := x.g[p]
			if !done {
				partial = true // not held
				continue
			}
			if x.partial[p] {
				partial = true
			}
			if pg+1 > g {
				g = pg + 1
			}
		}
		x.g[cur] = g
		if partial {
			x.partial[cur] = true
		} else {
			keepGen(cur, g)
		}
		stack = stack[:len(stack)-1]
	}
	g, ok := x.g[v]
	return g, ok
}

// behindSet answers "is v behind since", expanding the versions under since
// only as far down as the generation asked about.
type behindSet struct {
	x     *gens
	known map[hash.Hash]bool // behind: a member, or a parent of an expanded version
	h     genHeap            // known and held, not yet expanded
}

func newBehindSet(cs store.ContentStore, since []hash.Hash) *behindSet {
	b := &behindSet{x: newGens(cs), known: map[hash.Hash]bool{}}
	for _, s := range since {
		if !s.IsZero() && !b.known[s] {
			b.known[s] = true
			b.push(s)
		}
	}
	return b
}

func (b *behindSet) push(v hash.Hash) {
	if g, ok := b.x.of(v); ok {
		heap.Push(&b.h, genItem{v: v, g: g})
	}
}

// has reports whether v is behind since. A v not held has no generation to
// bound by, so every version under since is expanded, as before the bound:
// only a held version's parents can name it. (Whether since's whole history
// is held would answer it at once, but that is a fact about this store, not
// about a hash, and the generations are kept for the process.)
func (b *behindSet) has(v hash.Hash) bool {
	if b.known[v] {
		return true
	}
	floor := -1
	if g, ok := b.x.of(v); ok && !mutBehindUnbounded {
		floor = g
	}
	for b.h.Len() > 0 && b.h[0].g > floor {
		it := heap.Pop(&b.h).(genItem)
		e, ok := b.x.load(it.v)
		if !ok {
			continue
		}
		for _, p := range e.Parents {
			if !p.IsZero() && !b.known[p] {
				b.known[p] = true
				b.push(p)
			}
		}
		if b.known[v] {
			return true
		}
	}
	return b.known[v]
}

type genItem struct {
	v hash.Hash
	g int
}

// genHeap is a max-heap by generation.
type genHeap []genItem

func (h genHeap) Len() int            { return len(h) }
func (h genHeap) Less(i, j int) bool  { return h[i].g > h[j].g }
func (h genHeap) Swap(i, j int)       { h[i], h[j] = h[j], h[i] }
func (h *genHeap) Push(x interface{}) { *h = append(*h, x.(genItem)) }
func (h *genHeap) Pop() interface{} {
	old := *h
	it := old[len(old)-1]
	*h = old[:len(old)-1]
	return it
}
