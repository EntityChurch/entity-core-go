package protocol

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestKeepAuthoredByThisPeerIsNotTheOwnRoad_B466: keep's own-identity road is
// the peer's own act, an explicit state of the dispatch (core §5.2, §6.2),
// never chosen by the author. Before B-466 any keep authored by this peer took
// it: a request presenting a capability stored a stranger's signature at the
// stranger's pointer, and a sub-dispatch at no authority stored one with no
// reach check. Now both take the caller's road: a signer other than the author
// is 400 invalid_params, and no authority is 403 capability_denied. The
// control is the same keep with an authority that reaches P.
func TestKeepAuthoredByThisPeerIsNotTheOwnRoad_B466(t *testing.T) {
	const p = "app/docs/a"
	f := newKeepFixture(t)
	asPeer := func(hctx *handler.HandlerContext) *handler.HandlerContext {
		hctx.Origin = handler.OriginRequest
		hctx.Author, hctx.AuthorHash = f.local.PeerID(), f.localID.ContentHash
		return hctx
	}
	stranger, strangerID := signOver(t, f.caller, f.doc)
	if got := sendKeep(t, asPeer(f.remote(t, []types.GrantEntry{keepOnly, getAppAll}, p)), stranger, strangerID); got.status != 400 || got.code != "invalid_params" {
		t.Fatalf("authored by this peer, presenting a capability, a stranger's signature: %d/%q, want 400 invalid_params", got.status, got.code)
	}
	if f.li.Has(types.InvariantSignaturePath(string(f.caller.PeerID()), f.doc.ContentHash)) {
		t.Fatal("a refused keep bound the stranger's pointer")
	}

	own, ownID := signOver(t, f.local, f.doc)
	noAuthority := asPeer(f.remote(t, nil, p))
	noAuthority.CallerCapability = entity.Entity{}
	if got := sendKeep(t, noAuthority, own, ownID); got.status != 403 || got.code != "capability_denied" {
		t.Fatalf("authored by this peer at no authority: %d/%q, want 403 capability_denied", got.status, got.code)
	}
	if got := sendKeep(t, asPeer(f.remote(t, []types.GrantEntry{keepOnly, getAppAll}, p)), own, ownID); got.status != 200 {
		t.Fatalf("control, authored by this peer under an authority that reaches P: %d/%q, want 200", got.status, got.code)
	}
}
