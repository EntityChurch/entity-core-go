package revision

import (
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
)

// A version's cover (EXTENSION-REVISION 4.0 §3.4, from FOLLOWING Am. 10
// §21.3). under(v) is {v} for a writing version, and for a version whose
// parents all share its root the union of its parents' under, keeping only
// the members no other member descends from. `since` and the relationship
// read it (§3.4, §4.4.6). Going in no longer mints from it: the 3.20
// cross-link mint retired with 4.0, which mints the derived version (§3.6).

// coverWalk computes under() over the versions cs holds. A version or a
// parent not held, and an ancestry question a shallow boundary leaves
// unanswered, is shallow: the merge answers 409 shallow_history naming it.
type coverWalk struct {
	cs      store.ContentStore
	memo    map[hash.Hash][]hash.Hash
	shallow hash.Hash
	// parents holds each version entry this walk decoded, nil for one not
	// held; reach holds each member's held ancestry and boundaries. Without
	// them maximal re-walked and re-decoded the whole history for every
	// pair of members: 97% of a 5-peer mesh's CPU, enough to hold a merge
	// for seconds (many-peer phase 1, 2026-12-16).
	parents map[hash.Hash][]hash.Hash
	held    map[hash.Hash]bool
	reach   map[hash.Hash]*coverReach
}

type coverReach struct {
	anc, bnd map[hash.Hash]bool
}

func newCoverWalk(cs store.ContentStore) *coverWalk {
	return &coverWalk{cs: cs, memo: map[hash.Hash][]hash.Hash{},
		parents: map[hash.Hash][]hash.Hash{}, held: map[hash.Hash]bool{}, reach: map[hash.Hash]*coverReach{}}
}

// load is loadVersionFromStore's parents, decoded once per walk.
func (w *coverWalk) load(v hash.Hash) ([]hash.Hash, bool) {
	if ps, ok := w.parents[v]; ok || w.held[v] {
		return ps, w.held[v]
	}
	ver, ok := loadVersionFromStore(w.cs, v)
	if !ok {
		w.parents[v] = nil
		return nil, false
	}
	w.parents[v], w.held[v] = ver.Parents, true
	return ver.Parents, true
}

// reachOf is heldAncestry(v) over the walk's decoded entries: v and every
// version reachable from it through held versions, and the boundaries the
// walk reached (held versions with a parent not held; v itself when it is
// not held). It is findVersion's complete walk, so the pair answer below is
// checkRelationship's.
func (w *coverWalk) reachOf(v hash.Hash) *coverReach {
	if r, ok := w.reach[v]; ok {
		return r
	}
	r := &coverReach{anc: map[hash.Hash]bool{}, bnd: map[hash.Hash]bool{}}
	w.reach[v] = r
	if _, ok := w.load(v); !ok {
		r.bnd[v] = true
		return r
	}
	r.anc[v] = true
	queue := []hash.Hash{v}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		ps, _ := w.load(cur)
		for _, p := range ps {
			if p.IsZero() {
				continue
			}
			if _, ok := w.load(p); !ok {
				r.bnd[cur] = true
				continue
			}
			if !r.anc[p] {
				r.anc[p] = true
				queue = append(queue, p)
			}
		}
	}
	return r
}

// behind is checkRelationship(a, b) == behind (a is an ancestor of b), from
// the two complete walks; shallow is its no-answer: neither found the
// other, and a boundary only one walk reached could hide either.
func (w *coverWalk) behind(a, b hash.Hash) (bool, hash.Hash) {
	ra, rb := w.reachOf(a), w.reachOf(b)
	if rb.anc[a] {
		return true, hash.Hash{}
	}
	if ra.anc[b] {
		return false, hash.Hash{}
	}
	oneWalk := map[hash.Hash]bool{}
	for x := range ra.bnd {
		if !rb.bnd[x] {
			oneWalk[x] = true
		}
	}
	for x := range rb.bnd {
		if !ra.bnd[x] {
			oneWalk[x] = true
		}
	}
	return false, smallestHash(oneWalk)
}

// under is §21.3's under(v), maximal members only, sorted.
func (w *coverWalk) under(v hash.Hash) []hash.Hash {
	if got, ok := w.memo[v]; ok {
		return got
	}
	ver, ok := loadVersionFromStore(w.cs, v)
	if !ok {
		w.shallow = v
		return nil
	}
	out := []hash.Hash{v}
	if len(ver.Parents) >= 2 {
		crossLink := true
		for _, p := range ver.Parents {
			pv, ok := loadVersionFromStore(w.cs, p)
			if !ok {
				// The test reads the parents' entries; one not held leaves
				// this version unclassified.
				w.shallow = v
				return nil
			}
			if pv.Root != ver.Root {
				crossLink = false
			}
		}
		if crossLink {
			var all []hash.Hash
			for _, p := range ver.Parents {
				all = append(all, w.under(p)...)
				if !w.shallow.IsZero() {
					return nil
				}
			}
			out = w.maximal(all)
		}
	}
	if w.shallow.IsZero() {
		w.memo[v] = out
	}
	return out
}

// maximal keeps the members of set that no other member descends from,
// deduplicated and sorted (so {root, parents: sorted(N)} is one entity at
// every peer). Pairs are asked in the order checkRelationship was asked
// them, so the shallow answer names the same boundary.
func (w *coverWalk) maximal(set []hash.Hash) []hash.Hash {
	uniq := map[hash.Hash]bool{}
	var members []hash.Hash
	for _, m := range set {
		if !uniq[m] {
			uniq[m] = true
			members = append(members, m)
		}
	}
	var out []hash.Hash
	for _, a := range members {
		covered := false
		for _, b := range members {
			if a == b {
				continue
			}
			isBehind, shallow := w.behind(a, b)
			if isBehind {
				covered = true
				break
			}
			if !shallow.IsZero() {
				w.shallow = shallow
				return nil
			}
		}
		if !covered {
			out = append(out, a)
		}
	}
	return tree.SortedParents(out)
}
