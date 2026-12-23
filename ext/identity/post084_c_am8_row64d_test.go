package identity

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Core -C Amendment 8 §14, row 64 arm (d): a write IDENTITY's own code makes
// with no caller and no dispatch (the arrival pass, on a handoff that arrived
// by sync) is IDENTITY's, judged against IDENTITY's grant, never the peer's
// own act. Under a grant that does not cover what the pass writes, nothing is
// written: the new key is minted no cap and the rotated-out key's cap is not
// marked. The control is TestHandoffMoves_ASyncedHandoffMovesTheCap: the same
// arrival under IDENTITY's declared grant moves the cap.
func TestPost084CAm8Row64d_IdentitysArrivalPassWritesOnlyWhatItsGrantCovers(t *testing.T) {
	c := newCapSeat(t, 0x70)
	hk, k2 := c.v.hk, c.k(0x75)
	// IDENTITY's grant, narrowed to its events: the pass may record what
	// failed and nothing else.
	narrow := []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Operations: types.CapabilityScope{Include: []string{"put"}},
		Resources:  types.CapabilityScope{Include: []string{"system/identity/events/*"}},
	}}
	if _, err := peer.InstallHandlerGrant(c.h.keypair, c.h.identity, c.cs, c.li, handlerPattern, narrow); err != nil {
		t.Fatal(err)
	}
	hh, _ := c.handoff(hk, k2, c.v.cert)
	mergeInOrder(t, c.contactSeat, true, []bind{{publicCertPath(hh), hh}})
	if got, ok := c.li.Get(publicCertPath(hh)); !ok || got != hh {
		t.Fatal("fixture: hk's handoff of C to k2 was refused on arrival")
	}
	if c.capAuthorizes(k2.id.ContentHash) {
		t.Error("the arrival pass minted k2 a cap its grant does not cover: a hook's write is its handler's (core -C Am. 8 §14)")
	}
	if !c.capAuthorizes(hk.id.ContentHash) {
		t.Error("the arrival pass marked hk's cap under a grant that does not cover revocation markers")
	}
}
