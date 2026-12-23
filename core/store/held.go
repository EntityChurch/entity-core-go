package store

import (
	"errors"
	"strings"

	"go.entitychurch.org/entity-core-go/core/hash"
)

// Held, core §6.2 system/signature:keep (post-0.8.3.30 C DRAFT 6 item 3c): a
// target is held while it is bound at a path in the peer's tree, or retained
// as an effect a specification declares (an extension's stored authority, a
// version a history extension retains, the peer's own grants and seed
// capability). Content in the content store for no declared reason is not
// held: when it is collected is the implementation's choice, and nothing reads
// it. Two peers that ran the same requests answer the same.

// HashBinder is a LocationIndex that can say whether any path binds h. A
// non-nil error is a store failure: the index could not say (core -K K8), and
// the bool means nothing.
type HashBinder interface {
	BindsHash(h hash.Hash) (bool, error)
}

// Retainer is a ContentStore that records the retentions a specification
// declares, each under the effect that declares it (companion DRAFT 8 items 6
// and 20: every retention names the event that ends it). Retain is idempotent
// per (hash, effect). Release ends one effect's retentions: a hash another
// effect still retains stays held, so two keepers of one link do not release
// each other's (companion §4, "two keepers, one signature").
//
// ReleaseExcept ends every effect whose name begins with prefix except the
// one named except (empty: none excepted). It is how a bound authority's
// retention ends on a replacement as well as a removal (companion DRAFT 9
// item 6): the generations of one path share a prefix (BoundPrefix), and the
// one the path now binds is the exception. RetainsUnder reports whether any
// effect with that prefix retains anything, so a write at a path that bounds
// no authority costs one lookup.
type Retainer interface {
	Retain(h hash.Hash, effect string) error
	Release(effect string) error
	ReleaseExcept(prefix, except string) error
	RetainsUnder(prefix string) (bool, error)
	Retains(h hash.Hash) (bool, error)
}

// ErrNoRetention is Retain on a content store that cannot record one. A
// declared retention that is not recorded is a target `keep` would refuse, so
// the effect that declares it fails rather than proceeding.
var ErrNoRetention = errors.New("content store records no retention")

// BindsHash reports whether any path in li binds h. An index that is not a
// HashBinder is walked in full: slow, and only as sure as its List, which has
// no error channel yet (workbench-go K-3). A non-nil error is a store
// failure: an actor that cannot establish whether h is bound MUST NOT act on
// either answer (core -K K8).
func BindsHash(li LocationIndex, h hash.Hash) (bool, error) {
	if li == nil {
		return false, nil
	}
	if b, ok := li.(HashBinder); ok {
		return b.BindsHash(h)
	}
	for _, e := range li.List("") {
		if e.Hash == h {
			return true, nil
		}
	}
	return false, nil
}

// Retain records h as retained by the declared effect named effect. An effect
// is named by what it is and where it is bound (EffectAt), so the event that
// ends it can name it again.
func Retain(cs ContentStore, h hash.Hash, effect string) error {
	if r, ok := cs.(Retainer); ok {
		return r.Retain(h, effect)
	}
	return ErrNoRetention
}

// Release ends every retention effect declared. It is the end event's half of
// a retention, and is a no-op for an effect that retains nothing.
func Release(cs ContentStore, effect string) error {
	if r, ok := cs.(Retainer); ok {
		return r.Release(effect)
	}
	return ErrNoRetention
}

// EffectAt names a declared effect by its kind and the path that binds it: a
// COMPUTE installation at its subgraph path, a SUBSCRIPTION at its subscription
// path, a CONTINUATION at its install path.
func EffectAt(kind, path string) string {
	return kind + " " + path
}

// BoundPrefix is the prefix every retention generation of the authority
// bound at path shares (BoundEffect). path is absolute, /{peer_id}/rest: the
// form a committed write's TreeChangeEvent carries.
func BoundPrefix(path string) string {
	return "bound " + path + "@"
}

// BoundEffect names one generation of the retention that serves the authority
// bound at path: the authority (an extension's own name for what it relies
// on, e.g. a grant's hash) is part of the name, so a replacing write that
// binds a different authority at path ends this generation and one that binds
// the same authority keeps it (companion DRAFT 9 item 6).
func BoundEffect(path, authority string) string {
	return BoundPrefix(path) + authority
}

// WrittenPrefix is the prefix every written mark at path shares
// (WrittenEffect). path is absolute, /{peer_id}/rest.
func WrittenPrefix(path string) string {
	return "written " + path + "@"
}

// WrittenEffect names the mark that the record h, bound at path, is the one
// its validating operation last wrote there (binding-admission §20.1, as
// §24.1 ends it: the proof ends with the record). A generation (BoundEffect)
// survives the handler's own rebinds of one authority; a mark names the exact
// record, so a record the handler replaced or consumed, bound again by
// anyone, carries none.
func WrittenEffect(path string, h hash.Hash) string {
	return WrittenPrefix(path) + h.String()
}

// ReleaseExcept ends every effect named with prefix except the one named
// except (Retainer.ReleaseExcept).
func ReleaseExcept(cs ContentStore, prefix, except string) error {
	if r, ok := cs.(Retainer); ok {
		return r.ReleaseExcept(prefix, except)
	}
	return ErrNoRetention
}

// RetainsUnder reports whether any effect named with prefix retains anything.
// A non-nil error is a store failure: it could not say.
func RetainsUnder(cs ContentStore, prefix string) (bool, error) {
	r, ok := cs.(Retainer)
	if !ok {
		return false, nil
	}
	return r.RetainsUnder(prefix)
}

// Retained reports whether h is retained by a declared effect. A non-nil
// error is a store failure: it could not say.
func Retained(cs ContentStore, h hash.Hash) (bool, error) {
	r, ok := cs.(Retainer)
	if !ok {
		return false, nil
	}
	return r.Retains(h)
}

// Held reports whether h is held: bound at a path in li, or retained in cs.
// Pass the durable store and index (DurableContent, DurableIndex): a request
// overlay holds nothing. A non-nil error is a store failure: neither "held"
// nor "not held" is established, and a caller MUST NOT act on either (core
// -K K8).
func Held(cs ContentStore, li LocationIndex, h hash.Hash) (bool, error) {
	bound, err := BindsHash(li, h)
	if err != nil {
		return false, err
	}
	if bound {
		return true, nil
	}
	return Retained(cs, h)
}

// BindsHash: no map from hash to path, so the map is walked, as LenPrefix is.
func (i *MemoryLocationIndex) BindsHash(h hash.Hash) (bool, error) {
	i.mu.RLock()
	defer i.mu.RUnlock()
	for _, bound := range i.paths {
		if bound == h {
			return true, nil
		}
	}
	return false, nil
}

// Retain records h as retained by effect.
func (s *MemoryContentStore) Retain(h hash.Hash, effect string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.retained == nil {
		s.retained = make(map[hash.Hash]map[string]struct{})
	}
	if s.retained[h] == nil {
		s.retained[h] = make(map[string]struct{})
	}
	s.retained[h][effect] = struct{}{}
	return nil
}

// Release ends effect's retentions.
func (s *MemoryContentStore) Release(effect string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for h, effects := range s.retained {
		delete(effects, effect)
		if len(effects) == 0 {
			delete(s.retained, h)
		}
	}
	return nil
}

// ReleaseExcept ends the retentions of every effect named with prefix but
// except.
func (s *MemoryContentStore) ReleaseExcept(prefix, except string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for h, effects := range s.retained {
		for effect := range effects {
			if effect != except && strings.HasPrefix(effect, prefix) {
				delete(effects, effect)
			}
		}
		if len(effects) == 0 {
			delete(s.retained, h)
		}
	}
	return nil
}

// RetainsUnder reports whether an effect named with prefix retains anything.
func (s *MemoryContentStore) RetainsUnder(prefix string) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, effects := range s.retained {
		for effect := range effects {
			if strings.HasPrefix(effect, prefix) {
				return true, nil
			}
		}
	}
	return false, nil
}

// Retains reports whether any effect retains h.
func (s *MemoryContentStore) Retains(h hash.Hash) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.retained[h]) > 0, nil
}

// BindsHash forwards to the canonical index; a namespace qualifies paths and
// never hashes.
func (n *NamespacedIndex) BindsHash(h hash.Hash) (bool, error) { return BindsHash(n.inner, h) }

// BindsHash forwards to the wrapped index.
func (n *NotifyingLocationIndex) BindsHash(h hash.Hash) (bool, error) { return BindsHash(n.inner, h) }

// Retain forwards to the wrapped store.
func (n *NotifyingContentStore) Retain(h hash.Hash, effect string) error {
	return Retain(n.inner, h, effect)
}

// Release forwards to the wrapped store.
func (n *NotifyingContentStore) Release(effect string) error { return Release(n.inner, effect) }

// ReleaseExcept forwards to the wrapped store.
func (n *NotifyingContentStore) ReleaseExcept(prefix, except string) error {
	return ReleaseExcept(n.inner, prefix, except)
}

// RetainsUnder forwards to the wrapped store.
func (n *NotifyingContentStore) RetainsUnder(prefix string) (bool, error) {
	return RetainsUnder(n.inner, prefix)
}

// Retains forwards to the wrapped store.
func (n *NotifyingContentStore) Retains(h hash.Hash) (bool, error) { return Retained(n.inner, h) }
