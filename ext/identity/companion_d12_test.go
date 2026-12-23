package identity

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Companion DRAFT 12 item 36: configure ignores an unverified controller. A
// genuine controller cert (K-of-N over the trusted quorum) and an unsigned
// one under the same quorum → 200, with a capability for the genuine
// controller only. Red before DRAFT 12: phase 3 refused the whole call with
// 403 controller_invalid — one unsigned cert anyone can bind denied
// configure. Control: the genuine controller is still issued its capability.
func TestCompanionD12_ConfigureIgnoresAnUnverifiedController(t *testing.T) {
	f := newD10(t)
	mkp, mID := f.key(0xf1)
	qID := f.quorum(types.QuorumData{Signers: []hash.Hash{mID.ContentHash}, Threshold: 1})
	_, good := f.key(0xf2)
	_, junk := f.key(0xf3)
	goodCert := f.put(makeIdentityCert(qID, good.ContentHash, types.FunctionController, types.ModePublic))
	f.sign(mkp, mID, goodCert)
	f.put(makeIdentityCert(qID, junk.ContentHash, types.FunctionController, types.ModePublic))

	live := enumerateLiveControllerCerts(f.cs, f.li, unwiredPeer, f.att.Index(), f.q, qID)
	if len(live.heads) != 1 || live.heads[0].ref.Hash != goodCert {
		t.Fatalf("phase 2 kept %d controller(s); want the genuine one only", len(live.heads))
	}

	kp, local := f.key(0xf4)
	w := &startupWriter{cs: f.cs, li: f.li}
	res, err := runConfigure(context.Background(), f.cs, f.li, unwiredPeer, w, f.att, f.q, kp, local,
		types.IdentityConfigureRequestData{TrustsQuorum: qID}, nil)
	if err != nil {
		t.Fatalf("configure with one genuine and one unsigned controller → %v, want 200", err)
	}
	if len(res.LocalPeerToControllerCaps) != 1 {
		t.Fatalf("caps = %d, want 1 (the genuine controller's)", len(res.LocalPeerToControllerCaps))
	}
	if _, ok := f.li.Get(localPeerToControllerCapPath(junk.ContentHash)); ok {
		t.Fatal("the unsigned controller was issued a capability")
	}
	if _, ok := f.li.Get(localPeerToControllerCapPath(good.ContentHash)); !ok {
		t.Fatal("the genuine controller was not issued a capability")
	}
}
