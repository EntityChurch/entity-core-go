package store

import (
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
)

// GetReader is a LocationIndex whose point read can say it could not read. A
// non-nil error is a store failure: the read did not complete, and it is
// NOT an answer of absence (core -K DRAFT 3 §3.3, Amendment 1 item 3: "a
// failure reading a marker fails the operation with 500 storage_error; it is
// never read as a marker that is absent"). Get keeps its two-value contract
// for the call sites that have not moved; a read whose answer decides
// authority moves to GetChecked.
type GetReader interface {
	GetErr(path string) (hash.Hash, bool, error)
}

// GetChecked reads path through li's error channel. An index that is not a
// GetReader cannot fail to read (an in-memory test double, a wrapper outside
// this package): its Get is the whole answer.
func GetChecked(li LocationIndex, path string) (hash.Hash, bool, error) {
	if li == nil {
		return hash.Hash{}, false, nil
	}
	if r, ok := li.(GetReader); ok {
		return r.GetErr(path)
	}
	h, ok := li.Get(path)
	return h, ok, nil
}

// GetErr is Get: a map read cannot fail (GetReader).
func (i *MemoryLocationIndex) GetErr(path string) (hash.Hash, bool, error) {
	h, ok := i.Get(path)
	return h, ok, nil
}

// GetErr reads through the read pool and returns lookupOn's failure, which
// Get folds into absence.
func (i *SqliteLocationIndex) GetErr(path string) (hash.Hash, bool, error) {
	return lookupOn(i.readDB, path)
}

// GetErr is Get through the inner index's error channel. A path that does
// not canonicalize is unbound, as Get answers it: that is the caller's
// address, not a store failure.
func (n *NamespacedIndex) GetErr(path string) (hash.Hash, bool, error) {
	abs, ok := n.canonicalizeChecked(path)
	if !ok {
		return hash.Hash{}, false, nil
	}
	return GetChecked(n.inner, abs)
}

func (n *NotifyingLocationIndex) GetErr(path string) (hash.Hash, bool, error) {
	return GetChecked(n.inner, path)
}

// GetErr is the overlay's own binding, else the inner index's checked read.
func (x *overlayIndex) GetErr(path string) (hash.Hash, bool, error) {
	if h, ok := x.o.paths[x.o.abs(path)]; ok {
		return h, true, nil
	}
	return GetChecked(x.inner, path)
}

// EntityReader is a ContentStore whose read can say it could not read: the
// content store's half of GetReader (F-6, S-2's class at the content store's
// base). A non-nil error is never an answer of "not held".
type EntityReader interface {
	GetErr(h hash.Hash) (entity.Entity, bool, error)
}

// GetEntityChecked reads h through cs's error channel. A store that is not an
// EntityReader cannot fail to read: its Get is the whole answer.
func GetEntityChecked(cs ContentStore, h hash.Hash) (entity.Entity, bool, error) {
	if cs == nil {
		return entity.Entity{}, false, nil
	}
	if r, ok := cs.(EntityReader); ok {
		return r.GetErr(h)
	}
	e, ok := cs.Get(h)
	return e, ok, nil
}

// GetErr is Get: a map read cannot fail (EntityReader).
func (s *MemoryContentStore) GetErr(h hash.Hash) (entity.Entity, bool, error) {
	e, ok := s.Get(h)
	return e, ok, nil
}

func (n *NotifyingContentStore) GetErr(h hash.Hash) (entity.Entity, bool, error) {
	return GetEntityChecked(n.inner, h)
}

// GetErr is the inner store's checked read, else the overlay's own entity. An
// inner failure is returned as-is, never covered by the overlay.
func (c *overlayContent) GetErr(h hash.Hash) (entity.Entity, bool, error) {
	e, ok, err := GetEntityChecked(c.inner, h)
	if err != nil || ok {
		return e, ok, err
	}
	e, ok = c.o.ents[h]
	return e, ok, nil
}
