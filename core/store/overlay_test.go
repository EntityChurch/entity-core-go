package store

import (
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/entity"
)

// TestRequestOverlay pins the request-scoped view (core rev 7 R-1): at a path
// the overlay binds, the overlay answers first — its entries are carried
// signatures that verified, and what the tree holds there may not
// (PROPOSAL-POST-0.8.3.30-C); an overlay entry fills an empty pointer for the
// request; nothing reaches the peer's state; and DurableIndex / DurableContent
// see through to what is actually bound.
func TestRequestOverlay(t *testing.T) {
	mk := func(s string) entity.Entity {
		raw, _ := cbor.Marshal(s)
		e, _ := entity.NewEntity("test/x", cbor.RawMessage(raw))
		return e
	}
	cs, li := NewMemoryContentStore(), NewMemoryLocationIndex()
	own, req := mk("own"), mk("req")
	_, _ = cs.Put(own)
	_ = li.Set("/Local/system/signature/a", own.ContentHash)

	o := NewRequestOverlay("Local")
	o.Bind("system/signature/a", req) // peer-relative: qualified as /Local/…
	o.Bind("/Other/system/signature/b", req)
	ix, cx := o.Index(li), o.Content(cs)

	if h, _ := ix.Get("/Local/system/signature/a"); h != req.ContentHash {
		t.Error("at a path the overlay binds, the request's verified signature answers first")
	}
	if h, _ := li.Get("/Local/system/signature/a"); h != own.ContentHash {
		t.Error("the overlay displaces nothing in the peer's own index")
	}
	if h, ok := ix.Get("/Other/system/signature/b"); !ok || h != req.ContentHash {
		t.Error("an overlay entry fills an empty slot for the request")
	}
	if !cx.Has(req.ContentHash) || cs.Has(req.ContentHash) {
		t.Error("the overlay's entity is visible through the view and absent from the store")
	}
	if li.Has("/Other/system/signature/b") {
		t.Error("nothing the overlay holds reaches the peer's index")
	}
	if h, ok := ix.Get("system/signature/a"); !ok || h != req.ContentHash {
		t.Error("a peer-relative overlay entry is qualified by the local namespace")
	}
	if l := ix.List("/Local/"); len(l) != 1 || l[0].Hash != req.ContentHash {
		t.Errorf("List through the overlay reports the overlay's entry at a shared path: %v", l)
	}
	if DurableIndex(ix) != LocationIndex(li) || DurableContent(cx) != cs || DurableIndex(li) != li {
		t.Error("Durable* must see through an overlay, and return anything else unchanged")
	}
	if n := len(ix.List("/Other/")); n != 1 {
		t.Errorf("List through the overlay: %d entries, want 1", n)
	}
}
