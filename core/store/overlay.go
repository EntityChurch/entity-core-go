package store

import (
	"strings"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
)

// RequestOverlay is a request-scoped view over a peer's content store and
// tree (core post-0.8.3.25 rev 7, S-10 §6.5 R-1): the signatures an inbound
// EXECUTE carries that this peer may not persist — its chain is rooted at no
// party the operator chose — are verified and made visible at their invariant
// pointer for this request's dispatch alone, so a handler that looks one up
// (find_signature_by_signer) finds it, while nothing reaches the content
// store or the tree.
//
// Reads consult the overlay FIRST at a path it binds. Every overlay entry is a
// carried signature that has already verified at its pointer, so it is never
// a worse answer than what the tree holds there — and the tree may hold
// something that does not verify: a write at a pointer is governed by
// capability (PROPOSAL-POST-0.8.3.30-C), and a reader that saw the tree's
// entity first would miss the genuine signature the request carried. Every
// other path reads the peer's own state. Writes pass through to the peer's
// state unchanged. The overlay is discarded with the request.
type RequestOverlay struct {
	paths   map[string]hash.Hash // absolute path → hash
	ents    map[hash.Hash]entity.Entity
	localNS string
}

// NewRequestOverlay returns an empty overlay for a peer whose namespace is
// localNS (its peer_id), used to qualify a peer-relative path on lookup.
func NewRequestOverlay(localNS string) *RequestOverlay {
	return &RequestOverlay{paths: map[string]hash.Hash{}, ents: map[hash.Hash]entity.Entity{}, localNS: localNS}
}

// Bind makes ent visible at path (and by its content hash) for the request.
func (o *RequestOverlay) Bind(path string, ent entity.Entity) {
	o.paths[o.abs(path)] = ent.ContentHash
	o.ents[ent.ContentHash] = ent
}

// Hold makes ent resolvable by its content hash for the request, bound
// nowhere (a signer's system/peer).
func (o *RequestOverlay) Hold(ent entity.Entity) { o.ents[ent.ContentHash] = ent }

// Len is the number of overlay bindings.
func (o *RequestOverlay) Len() int { return len(o.paths) }

func (o *RequestOverlay) abs(path string) string {
	if strings.HasPrefix(path, "/") {
		return path
	}
	return "/" + o.localNS + "/" + path
}

// Index wraps inner with the overlay's bindings.
func (o *RequestOverlay) Index(inner LocationIndex) LocationIndex {
	return &overlayIndex{inner: inner, o: o}
}

// Content wraps inner with the overlay's entities.
func (o *RequestOverlay) Content(inner ContentStore) ContentStore {
	return &overlayContent{inner: inner, o: o}
}

type overlayIndex struct {
	inner LocationIndex
	o     *RequestOverlay
}

func (x *overlayIndex) Set(path string, h hash.Hash) error { return x.inner.Set(path, h) }

func (x *overlayIndex) Get(path string) (hash.Hash, bool) {
	if h, ok := x.o.paths[x.o.abs(path)]; ok {
		return h, true
	}
	return x.inner.Get(path)
}

func (x *overlayIndex) Has(path string) bool {
	_, ok := x.Get(path)
	return ok
}

func (x *overlayIndex) Remove(path string) (hash.Hash, bool, error) { return x.inner.Remove(path) }

func (x *overlayIndex) List(prefix string) []LocationEntry {
	out, _ := x.ListErr(prefix)
	return out
}

// ListErr is the overlay laid over the inner index's checked listing; an inner
// failure is returned as-is, never covered by the overlay's own paths.
func (x *overlayIndex) ListErr(prefix string) ([]LocationEntry, error) {
	out, err := ListChecked(x.inner, prefix)
	if err != nil {
		return out, err
	}
	for i, e := range out {
		if h, ok := x.o.paths[x.o.abs(e.Path)]; ok {
			out[i].Hash = h
		}
	}
	absPrefix := x.o.abs(prefix)
	for p, h := range x.o.paths {
		if !strings.HasPrefix(p, absPrefix) || x.inner.Has(p) {
			continue
		}
		out = append(out, LocationEntry{Path: p, Hash: h})
	}
	return out, nil
}

func (x *overlayIndex) LenPrefix(prefix string) int {
	n := x.inner.LenPrefix(prefix)
	absPrefix := x.o.abs(prefix)
	for p := range x.o.paths {
		if strings.HasPrefix(p, absPrefix) && !x.inner.Has(p) {
			n++
		}
	}
	return n
}

func (x *overlayIndex) CompareAndSwap(path string, expected, new hash.Hash) error {
	return x.inner.CompareAndSwap(path, expected, new)
}

func (x *overlayIndex) CompareAndRemove(path string, expected hash.Hash) error {
	return x.inner.CompareAndRemove(path, expected)
}

// SetWithContext / RemoveWithContext keep the inner index's change events.
func (x *overlayIndex) SetWithContext(path string, h hash.Hash, ctx *MutationContext) (*CascadeResult, error) {
	if cw, ok := x.inner.(ContextualWriter); ok {
		return cw.SetWithContext(path, h, ctx)
	}
	return nil, x.inner.Set(path, h)
}

func (x *overlayIndex) RemoveWithContext(path string, ctx *MutationContext) (hash.Hash, bool, *CascadeResult, error) {
	if cw, ok := x.inner.(ContextualWriter); ok {
		return cw.RemoveWithContext(path, ctx)
	}
	h, ok, err := x.inner.Remove(path)
	return h, ok, nil, err
}

// SetIfWithContext / RemoveIfWithContext write the inner index, whose
// bindings the condition is about.
func (x *overlayIndex) SetIfWithContext(path string, expected, h hash.Hash, ctx *MutationContext) (*CascadeResult, error) {
	if cw, ok := x.inner.(ConditionalWriter); ok {
		return cw.SetIfWithContext(path, expected, h, ctx)
	}
	return nil, ErrConditionalUnsupported
}

func (x *overlayIndex) RemoveIfWithContext(path string, expected hash.Hash, ctx *MutationContext) (*CascadeResult, error) {
	if cw, ok := x.inner.(ConditionalWriter); ok {
		return cw.RemoveIfWithContext(path, expected, ctx)
	}
	return nil, ErrConditionalUnsupported
}

type overlayContent struct {
	inner ContentStore
	o     *RequestOverlay
}

func (c *overlayContent) Put(e entity.Entity) (hash.Hash, error) { return c.inner.Put(e) }

func (c *overlayContent) Get(h hash.Hash) (entity.Entity, bool) {
	if e, ok := c.inner.Get(h); ok {
		return e, true
	}
	e, ok := c.o.ents[h]
	return e, ok
}

func (c *overlayContent) Has(h hash.Hash) bool {
	_, ok := c.Get(h)
	return ok
}

func (c *overlayContent) Remove(h hash.Hash) bool { return c.inner.Remove(h) }
func (c *overlayContent) Len() int                { return c.inner.Len() }

// DurableIndex returns the peer's own index beneath a request overlay — what
// is actually bound — or li itself when it is not an overlay. A handler that
// persists something as its own authorized effect asks this, never the
// overlay: through the overlay, a request-scoped signature reads as bound.
func DurableIndex(li LocationIndex) LocationIndex {
	if x, ok := li.(*overlayIndex); ok {
		return x.inner
	}
	return li
}

// DurableContent is DurableIndex for the content store.
func DurableContent(cs ContentStore) ContentStore {
	if c, ok := cs.(*overlayContent); ok {
		return c.inner
	}
	return cs
}
