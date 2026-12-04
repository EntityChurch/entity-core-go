package quorum

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/attestation"
)

// G-C-8 under companion DRAFT 3 §0: a superseding quorum-publish is
// validated by the PREVIOUS publish's properties.signers (QUORUM §3.3), not
// the current set — both for liveness (QUORUM's registered attesting
// verifier) and for what its creating operation keeps.
//
// Since companion DRAFT 14 item 41 a publish that names the current set C
// and is signed by C is anchored, superseding or not, so P2 here names a set
// that is neither C nor P1's: only clause 2 (continuing) can make it verify,
// which is the rule this test was written for. The anchored case is
// companion_d14_test.go's.
func TestCompanionD3_SupersedingPublishIsCheckedAgainstThePreviousSigners(t *testing.T) {
	f := newFixture()
	a, b, d := newSigner(t, 0x51), newSigner(t, 0x52), newSigner(t, 0x54)
	for _, s := range []signer{a, b, d} {
		f.bindIdentity(t, s)
	}
	q := f.putQuorum(t, []hash.Hash{a.idHash, b.idHash}, 1, "")

	publish := func(signers []hash.Hash, supersedes *hash.Hash) (hash.Hash, types.AttestationData) {
		props, _ := types.EncodeProperties(types.QuorumPublishProperties{Kind: types.KindQuorumPublish, Signers: signers, Threshold: 1})
		att := types.AttestationData{Attesting: q, Attested: q, Properties: props, Supersedes: supersedes}
		ent, err := att.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		f.cs.Put(ent)
		f.li.Set(QuorumEventPath(q, ent.ContentHash), ent.ContentHash)
		f.att.Index().Add(ent.ContentHash, att)
		return ent.ContentHash, att
	}
	h1, p1 := publish([]hash.Hash{a.idHash, b.idHash}, nil)
	f.signTargetAt(t, a, h1)
	if !attestation.IsAttestationLive(f.cs, f.li, f.att.Index(), h1, p1, 0) {
		t.Fatal("P1, signed by a member of the quorum's set, is not live")
	}

	// P1 verifies (it names the current set {a, b}, and a signed it). After
	// a quorum-update it would not, at a reader that holds the update, and
	// nothing would continue from it (DRAFT 14 item 41's stated cost): that
	// case is companion_d14_test.go's.
	h2, p2 := publish([]hash.Hash{d.idHash}, &h1)
	if got := f.q.entitledSigners(p2, nil); !sameSigners(got, []hash.Hash{a.idHash, b.idHash}) {
		t.Fatalf("entitled signers of the superseding publish = %v, want the previous publish's {a, b}", got)
	}
	// Signed only by the NEW set it names: not the statement of the party
	// entitled to supersede, so P1 stays live.
	f.signTargetAt(t, d, h2)
	if !attestation.IsAttestationLive(f.cs, f.li, f.att.Index(), h1, p1, 0) {
		t.Fatal("P2 signed only by its own new signer set superseded P1 — a supersede is checked against the previous signers (QUORUM §3.3)")
	}
	// Control: signed by a previous signer → P1 superseded.
	f.signTargetAt(t, b, h2)
	if attestation.IsAttestationLive(f.cs, f.li, f.att.Index(), h1, p1, 0) {
		t.Fatal("control: P2 signed by a previous signer did not supersede P1")
	}
	if !attestation.IsAttestationLive(f.cs, f.li, f.att.Index(), h2, p2, 0) {
		t.Fatal("control: P2 is not live")
	}
}
