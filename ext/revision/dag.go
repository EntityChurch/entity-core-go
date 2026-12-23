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
	versions, hashes, _ := walkHistoryFrom(cs, []hash.Hash{head}, limit, sinceOf(since))
	return versions, hashes
}

// walkHistoryFrom is walkHistory from a SET of starting versions, each
// inclusive (fetch's `frontier`, KEPT §3f.4), and also reports has_more: true
// exactly when a version reachable from the walk's start, and not at or
// behind `since`, was not returned (§3f.4's definition).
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
func walkHistoryFrom(cs store.ContentStore, starts []hash.Hash, limit int, since []hash.Hash) ([]types.RevisionEntryData, []hash.Hash, bool) {
	behind := behindSince(cs, since)

	// The walked set: held versions reachable from a start, not behind since.
	entries := make(map[hash.Hash]types.RevisionEntryData)
	var queue []hash.Hash
	for _, s := range starts {
		if !s.IsZero() {
			queue = append(queue, s)
		}
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if behind[cur] {
			continue
		}
		if _, seen := entries[cur]; seen {
			continue
		}
		v, ok := loadVersionFromStore(cs, cur)
		if !ok {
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

// behindSince is every member of `since` and every held version reachable
// from one by parent links (KEPT §3g.1): behind the list is behind any member
// (per-file DRAFT 5 §12.4). No member, or a zero one, is behind nothing. An ancestor that is
// not held cannot be walked past, and is not returned by any walk either.
func behindSince(cs store.ContentStore, since []hash.Hash) map[hash.Hash]bool {
	behind := make(map[hash.Hash]bool)
	var queue []hash.Hash
	for _, s := range since {
		if !s.IsZero() && !behind[s] {
			behind[s] = true
			queue = append(queue, s)
		}
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		v, ok := loadVersionFromStore(cs, cur)
		if !ok {
			continue
		}
		for _, p := range v.Parents {
			if !p.IsZero() && !behind[p] {
				behind[p] = true
				queue = append(queue, p)
			}
		}
	}
	return behind
}

// sinceOf is a single since as a list: none when zero.
func sinceOf(h hash.Hash) []hash.Hash {
	if h.IsZero() {
		return nil
	}
	return []hash.Hash{h}
}
