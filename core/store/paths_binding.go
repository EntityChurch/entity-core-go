package store

import (
	"fmt"
	"sort"

	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/hash"
)

// HashPathLister is a LocationIndex that can list every path binding h. A
// non-nil error is a store failure: the index could not say, and the list
// means nothing (core -K K8).
type HashPathLister interface {
	PathsBinding(h hash.Hash) ([]string, error)
}

// PathsBinding returns every path in li that binds h, sorted. It is how an
// admission rule asks "is h bound at a path this principal may read?" (core
// -L: readable, never held). An index that is not a HashPathLister is walked
// through its checked listing. A non-nil error is a store failure: a caller
// MUST NOT read the empty list as "bound nowhere".
func PathsBinding(li LocationIndex, h hash.Hash) ([]string, error) {
	if li == nil {
		return nil, nil
	}
	if p, ok := li.(HashPathLister); ok {
		return p.PathsBinding(h)
	}
	entries, err := ListChecked(li, "")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.Hash == h {
			out = append(out, e.Path)
		}
	}
	sort.Strings(out)
	return out, nil
}

// PathsBinding walks the map: there is no hash-to-path map, as for BindsHash.
func (i *MemoryLocationIndex) PathsBinding(h hash.Hash) ([]string, error) {
	i.mu.RLock()
	defer i.mu.RUnlock()
	var out []string
	for p, bound := range i.paths {
		if bound == h {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out, nil
}

// PathsBinding reads locations_by_hash. A query, scan or iteration failure is
// an ErrStorage, never an empty answer.
func (i *SqliteLocationIndex) PathsBinding(h hash.Hash) ([]string, error) {
	rows, err := i.readDB.Query(`SELECT path FROM locations WHERE hash = ? ORDER BY path`, h.Bytes())
	if err != nil {
		return nil, fmt.Errorf("%w: sqlite paths binding: %v", ecerrors.ErrStorage, err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, fmt.Errorf("%w: sqlite paths binding scan: %v", ecerrors.ErrStorage, err)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: sqlite paths binding: %v", ecerrors.ErrStorage, err)
	}
	return out, nil
}

// PathsBinding forwards to the canonical index; a namespace qualifies paths
// and never hashes, so the canonical (absolute) paths are the answer.
func (n *NamespacedIndex) PathsBinding(h hash.Hash) ([]string, error) {
	return PathsBinding(n.inner, h)
}

// PathsBinding forwards to the wrapped index.
func (n *NotifyingLocationIndex) PathsBinding(h hash.Hash) ([]string, error) {
	return PathsBinding(n.inner, h)
}

// PathsBinding is the overlay laid over the inner index's answer: a path the
// overlay binds answers with the overlay's hash, as Get does.
func (x *overlayIndex) PathsBinding(h hash.Hash) ([]string, error) {
	inner, err := PathsBinding(x.inner, h)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	for _, p := range inner {
		if oh, ok := x.o.paths[x.o.abs(p)]; ok && oh != h {
			continue
		}
		seen[x.o.abs(p)] = true
		out = append(out, p)
	}
	for p, oh := range x.o.paths {
		if oh == h && !seen[p] {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out, nil
}
