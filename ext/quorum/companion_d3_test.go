package quorum

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/attestation"
)

// G-C-8 under companion DRAFT 3 §0: a superseding quorum-publish is
// validated by the PREVIOUS publish's properties.signers (QUORUM §3.3), not
// the current set — both for liveness (the attestation index's
// PartyVerifier) and for what its creating operation keeps.
func TestCompanionD3_SupersedingPublishIsCheckedAgainstThePreviousSigners(t *testing.T) {
	f := newFixture()
	a, b, c := newSigner(t, 0x51), newSigner(t, 0x52), newSigner(t, 0x53)
	for _, s := range []signer{a, b, c} {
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

	// A live quorum-update moves the CURRENT set to {c}, so "the current
	// set" and "the previous publish's signers" now differ.
	hU := f.publishQuorumUpdate(t, q, []hash.Hash{c.idHash}, 1, nil, 0)
	f.signTargetAt(t, a, hU)
	f.q.InvalidateCache(q)
	if cur, _, err := f.q.CurrentSignerSet(q); err != nil || !sameSigners(cur, []hash.Hash{c.idHash}) {
		t.Fatalf("current set = %v (%v), want {c}", cur, err)
	}

	h2, p2 := publish([]hash.Hash{c.idHash}, &h1)
	if got := f.q.entitledSigners(p2); !sameSigners(got, []hash.Hash{a.idHash, b.idHash}) {
		t.Fatalf("entitled signers of the superseding publish = %v, want the previous publish's {a, b}", got)
	}
	// Signed only by the NEW set: not the statement of the party entitled
	// to supersede, so P1 stays live.
	f.signTargetAt(t, c, h2)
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
