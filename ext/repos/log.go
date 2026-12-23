package repos

import (
	"fmt"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
)

// PageVersions is how many versions this writer puts on one page before it
// opens the next. Ours, not the convention's: §5.1 names no size and a
// reader assumes none. Rust's PAGE_VERSIONS, so the two write alike.
const PageVersions = 64

// Write is one record to bind: a peer-relative key and its entity.
type Write struct {
	Key    string
	Entity entity.Entity
}

// AppendLog is the writes that put version at the front of repo's log
// (§5.1): the current page (or a new one when it is full or none exists),
// then the head. head and page are what is bound now, page the one
// head.Current names. A version already on the current page writes nothing.
// Pages are addressed by key, never chained, renumbered, merged or
// compacted, and a producer never emits an unbounded page.
func AppendLog(repo RepoID, head *LogHead, page *LogPage, version hash.Hash, nowMs uint64) ([]Write, error) {
	if head != nil && page != nil {
		if page.Page != head.Current {
			return nil, fmt.Errorf("%w: the head names page %d and page %d was read", ErrPageIsNotTheKey, head.Current, page.Page)
		}
		for _, v := range page.Versions {
			if v == version {
				return nil, nil
			}
		}
	}
	var number, oldest uint64
	var versions []hash.Hash
	switch {
	case head != nil && page != nil && len(page.Versions) < PageVersions:
		number, oldest = head.Current, head.Oldest
		versions = append(versions, page.Versions...)
	case head != nil:
		// Full, or the head names a page that is not bound: a new key,
		// never the old one rewritten.
		number, oldest = head.Current+1, head.Oldest
	}
	// Newest first within the page.
	versions = append([]hash.Hash{version}, versions...)
	pe, err := LogPage{Page: number, Versions: versions, UpdatedAt: nowMs}.Entity()
	if err != nil {
		return nil, err
	}
	he, err := LogHead{Repo: repo, Current: number, Oldest: oldest, UpdatedAt: nowMs}.Entity()
	if err != nil {
		return nil, err
	}
	return []Write{{LogPageKey(repo, number), pe}, {LogHeadKey(repo), he}}, nil
}
