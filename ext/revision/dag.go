package revision

import (
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// walkHistory walks the version DAG from head, in walkHistoryFrom's order.
// Returns up to limit versions (0 = unlimited) and their hashes in order visited.
// If since is non-zero, returns nothing at or behind it (walkHistoryFrom).
func walkHistory(cs store.ContentStore, head hash.Hash, limit int, since hash.Hash) ([]types.RevisionEntryData, []hash.Hash) {
	versions, hashes, _ := walkHistoryFrom(cs, []hash.Hash{head}, limit, sinceOf(since), false)
	return versions, hashes
}

// walkHistoryFrom is walkHistory from a SET of starting versions, each
// inclusive (fetch's `frontier`, KEPT §3f.4), and also reports has_more: true
// exactly when a version reachable from the walk's start, and either listed
// or not behind `since`, was not returned (§3f.4's definition, FOLLOWING
// §28.2).
//
// listed says the starts were asked for by name (fetch's `frontier`): each
// is returned even when it is behind `since`, and the walk from it still
// stops at `since` (FOLLOWING §28.2). A responder never refuses an explicit
// ask because it judges the caller to hold the version: a shallow caller, or
// one under a history bound, holds a version and not its history. The head
// is not listed: a head behind `since` is one the caller holds.
//
// Behind `since` is `since` and every version reachable from it through any
// parent (KEPT §3g.1, REV-FETCH-SINCE-MERGE; arch -22-a G-21b-3). The walk
// returns what is reachable from its start and not reachable from `since`:
// skipping `since` alone returned the ancestors of `since` a merge reaches
// through its other parent — versions the caller said it holds.
//
// The order is breadth-first from the start, except that a version comes
// only after every walked version that names it as a parent (Kahn's order
// over the walked set). A page cut anywhere then holds every descendant of
// what it returned, so a later page started at its frontier (the parents of
// what it returned that it did not return) returns nothing twice
// (REV-FETCH-BUDGET-1). A plain breadth-first cut did not: H → {A, B},
// A → C, B → D → C, cut after C, gave the frontier {D}, and D's page
// returned C again.
func walkHistoryFrom(cs store.ContentStore, starts []hash.Hash, limit int, since []hash.Hash, listed bool) ([]types.RevisionEntryData, []hash.Hash, bool) {
	behind := newBehindSet(cs, since)

	// The walked set: held versions reachable from a start, not behind
	// since, and every listed start. A listed start's parents are behind
	// since whenever it is (behind is closed under parents), so its walk
	// stops there.
	entries := make(map[hash.Hash]types.RevisionEntryData)
	asked := make(map[hash.Hash]bool, len(starts))
	var queue []hash.Hash
	for _, s := range starts {
		if !s.IsZero() {
			queue = append(queue, s)
			asked[s] = listed && !mutFrontierSkip
		}
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if _, seen := entries[cur]; seen {
			continue
		}
		// Held first: a version not held is never returned, and asking
		// whether one is behind is the one question the bound cannot cut.
		v, ok := loadVersionFromStore(cs, cur)
		if !ok {
			continue
		}
		if behind.has(cur) && !asked[cur] {
			continue
		}
		if mutSinceAtOrBehind && !asked[cur] && atOrBehindSince(cs, cur, behind.has) {
			continue
		}
		entries[cur] = v
		queue = append(queue, v.Parents...)
	}

	// children: how many walked versions name each as a parent.
	children := make(map[hash.Hash]int, len(entries))
	for _, v := range entries {
		named := make(map[hash.Hash]bool, len(v.Parents))
		for _, p := range v.Parents {
			if _, in := entries[p]; in && !named[p] {
				named[p] = true
				children[p]++
			}
		}
	}

	var versions []types.RevisionEntryData
	var hashes []hash.Hash
	queued := make(map[hash.Hash]bool, len(entries))
	for _, s := range starts {
		if _, in := entries[s]; in && children[s] == 0 && !queued[s] {
			queued[s] = true
			queue = append(queue, s)
		}
	}
	for len(queue) > 0 {
		if limit > 0 && len(versions) >= limit {
			break
		}
		cur := queue[0]
		queue = queue[1:]
		v := entries[cur]
		versions = append(versions, v)
		hashes = append(hashes, cur)
		named := make(map[hash.Hash]bool, len(v.Parents))
		for _, p := range v.Parents {
			if _, in := entries[p]; !in || named[p] {
				continue
			}
			named[p] = true
			children[p]--
			if children[p] == 0 && !queued[p] {
				queued[p] = true
				queue = append(queue, p)
			}
		}
	}
	return versions, hashes, len(hashes) < len(entries)
}

// sinceOf is a single since as a list: none when zero.
func sinceOf(h hash.Hash) []hash.Hash {
	if h.IsZero() {
		return nil
	}
	return []hash.Hash{h}
}

// atOrBehindSince is REV-SINCE-BEHIND's mutation (FOLLOWING §28.4): `since`
// read by §3.4's at or behind, as §26.3 put it before §28.1. A version
// whose content versions are each behind `since` is withheld, though the
// caller holds no such version: holding M is not holding a cross-link whose
// content sits under M. Read only under the mutation's tag.
func atOrBehindSince(cs store.ContentStore, v hash.Hash, behind func(hash.Hash) bool) bool {
	under, ok := contentUnder(cs, v)
	if !ok || (len(under) == 1 && under[0] == v) {
		return false
	}
	for _, u := range under {
		if !behind(u) {
			return false
		}
	}
	return true
}
