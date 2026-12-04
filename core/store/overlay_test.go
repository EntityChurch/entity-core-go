package store

import (
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/entity"
)

// TestRequestOverlay pins the request-scoped view (core rev 7 R-1): the
// peer's own binding wins over the overlay's; an overlay entry fills an empty
// slot for the request; nothing reaches the peer's state; and DurableIndex /
// DurableContent see through to what is actually bound.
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

	if h, _ := ix.Get("/Local/system/signature/a"); h != own.ContentHash {
		t.Error("the peer's own binding must win over the overlay's (a verified binding is never displaced)")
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
	if h, ok := ix.Get("/Local/system/signature/a"); !ok || h != own.ContentHash {
		t.Error("a peer-relative overlay entry is qualified by the local namespace")
	}
	if DurableIndex(ix) != LocationIndex(li) || DurableContent(cx) != cs || DurableIndex(li) != li {
		t.Error("Durable* must see through an overlay, and return anything else unchanged")
	}
	if n := len(ix.List("/Other/")); n != 1 {
		t.Errorf("List through the overlay: %d entries, want 1", n)
	}
}
