package quorum

import (
	"context"
	"errors"
	"testing"

	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Companion DRAFT 11 (items 29–31): the set that judges a statement about a
// quorum's own event is that event's, the walk counts only a verified link
// forward from the quorum entity, and a fork determines no set. TV-QF12–15
// and the new QF14a are stated on answers (item 30): there is no cache to
// observe.

// d11 is a fixture with concrete signers bound.
func d11(t *testing.T, seeds ...byte) (*fixture, []signer) {
	t.Helper()
	f := newFixture()
	var ss []signer
	for _, b := range seeds {
		s := newSigner(t, b)
		f.bindIdentity(t, s)
		ss = append(ss, s)
	}
	return f, ss
}

// revoke binds a revocation of target stated by attesting, signed by signedBy.
func (f *fixture) revoke(t *testing.T, attesting, target hash.Hash, signedBy ...signer) hash.Hash {
	t.Helper()
	props, _ := types.EncodeProperties(struct {
		Kind string `cbor:"kind"`
	}{Kind: types.KindRevocation})
	a := types.AttestationData{Attesting: attesting, Attested: target, Properties: props}
	ent, err := a.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.cs.Put(ent); err != nil {
		t.Fatal(err)
	}
	for _, s := range signedBy {
		f.signTargetAt(t, s, ent.ContentHash)
	}
	f.att.Index().Add(ent.ContentHash, a)
	return ent.ContentHash
}

func wantSet(t *testing.T, f *fixture, q hash.Hash, want []hash.Hash, what string) {
	t.Helper()
	got, _, err := f.q.CurrentSignerSet(q)
	if err != nil || !sameSigners(got, want) {
		t.Fatalf("%s: signer set %v, %v; want %v", what, got, err, want)
	}
}

// TV-QF13 on answers: a valid update arrives → the next call returns its set.
// TV-QF14: an update that fails K-of-N → the set is unchanged. TV-QF14a: the
// same update with its K-th signature kept afterwards, no other write → the
// next call returns its set. Red with a cache that answers from before the
// late signature (the landed non-trigger 1).
func TestCompanionD11_TV_QF13_14_14a_OnAnswers(t *testing.T) {
	f, s := d11(t, 0x11, 0x22, 0x33)
	a, b, c := s[0], s[1], s[2]
	q := f.putQuorum(t, []hash.Hash{a.idHash, b.idHash, c.idHash}, 2, types.SignerResolutionConcrete)
	wantSet(t, f, q, []hash.Hash{a.idHash, b.idHash, c.idHash}, "before")

	u := f.publishQuorumUpdate(t, q, []hash.Hash{a.idHash}, 1, nil, 0, a)
	wantSet(t, f, q, []hash.Hash{a.idHash, b.idHash, c.idHash}, "TV-QF14: 1 of 2 signatures")

	f.signTargetAt(t, b, u)
	wantSet(t, f, q, []hash.Hash{a.idHash}, "TV-QF14a: the K-th signature kept afterwards")

	d := newSigner(t, 0x44)
	f.bindIdentity(t, d)
	f.publishQuorumUpdate(t, q, []hash.Hash{d.idHash}, 1, &u, 0, a)
	wantSet(t, f, q, []hash.Hash{d.idHash}, "TV-QF13: a valid successor arrives")
}

// TV-QF15 on answers: an update of quorum A changes nothing about B's set.
func TestCompanionD11_TV_QF15_OtherQuorumUnchanged(t *testing.T) {
	f, s := d11(t, 0x11, 0x22)
	qA := f.putQuorum(t, []hash.Hash{s[0].idHash}, 1, types.SignerResolutionConcrete)
	qB := f.putQuorum(t, []hash.Hash{s[1].idHash}, 1, types.SignerResolutionConcrete)
	f.publishQuorumUpdate(t, qA, []hash.Hash{s[1].idHash}, 1, nil, 0, s[0])
	wantSet(t, f, qA, []hash.Hash{s[1].idHash}, "A after its update")
	wantSet(t, f, qB, []hash.Hash{s[1].idHash}, "B untouched")
}

// Item 30, forward from the quorum entity: an unsigned first update naming X,
// then a successor of it signed by X. The successor verifies over the set its
// predecessor names, but its predecessor is not a link, so nothing above it
// is reached. Live at go through 77b2ab3: the walk started from every update
// in the index, and X took the quorum. Red with the walk starting anywhere.
func TestCompanionD11_AnUnverifiedLinkCarriesNothingAboveIt(t *testing.T) {
	f, s := d11(t, 0x51, 0x52)
	m, x := s[0], s[1]
	q := f.putQuorum(t, []hash.Hash{m.idHash}, 1, types.SignerResolutionConcrete)
	u1 := f.publishQuorumUpdate(t, q, []hash.Hash{x.idHash}, 1, nil, 0)
	f.publishQuorumUpdate(t, q, []hash.Hash{x.idHash}, 1, &u1, 0, x)
	wantSet(t, f, q, []hash.Hash{m.idHash}, "unsigned link, then X's successor")
	// Control: M signs the first link, and the chain is X's.
	f.signTargetAt(t, m, u1)
	wantSet(t, f, q, []hash.Hash{x.idHash}, "control: the first link signed by M")
}

// Item 29: a successor of update U is judged over U's set, with no walk. An
// unsigned one terminates and changes nothing; one signed by K of U's set is
// the new head.
func TestCompanionD11_ASuccessorOfAnOwnUpdateIsJudgedByItsSet(t *testing.T) {
	f, s := d11(t, 0x61, 0x62, 0x63)
	fk, n, z := s[0], s[1], s[2]
	q := f.putQuorum(t, []hash.Hash{fk.idHash}, 1, types.SignerResolutionConcrete)
	u := f.publishQuorumUpdate(t, q, []hash.Hash{n.idHash}, 1, nil, 0, fk)
	f.publishQuorumUpdate(t, q, []hash.Hash{z.idHash}, 1, &u, 0)
	wantSet(t, f, q, []hash.Hash{n.idHash}, "unsigned successor")
	f.publishQuorumUpdate(t, q, []hash.Hash{z.idHash}, 1, &u, 0, fk)
	wantSet(t, f, q, []hash.Hash{n.idHash}, "successor signed by the set U replaced")
	f.publishQuorumUpdate(t, q, []hash.Hash{z.idHash}, 1, &u, 1, n)
	wantSet(t, f, q, []hash.Hash{z.idHash}, "control: successor signed by U's set")
}

// Item 29: a quorum revokes its own update, judged by the set that update
// installed; predecessor revival restores the set before it. The set the
// update replaced cannot revoke it.
func TestCompanionD11_AQuorumRevokesItsOwnUpdate(t *testing.T) {
	t.Run("by the set U installed", func(t *testing.T) {
		f, s := d11(t, 0x71, 0x72)
		fk, n := s[0], s[1]
		q := f.putQuorum(t, []hash.Hash{fk.idHash}, 1, types.SignerResolutionConcrete)
		u := f.publishQuorumUpdate(t, q, []hash.Hash{n.idHash}, 1, nil, 0, fk)
		f.revoke(t, q, u, n)
		wantSet(t, f, q, []hash.Hash{fk.idHash}, "revoked by N")
	})
	t.Run("not by the set U replaced", func(t *testing.T) {
		f, s := d11(t, 0x71, 0x72)
		fk, n := s[0], s[1]
		q := f.putQuorum(t, []hash.Hash{fk.idHash}, 1, types.SignerResolutionConcrete)
		u := f.publishQuorumUpdate(t, q, []hash.Hash{n.idHash}, 1, nil, 0, fk)
		f.revoke(t, q, u, fk)
		wantSet(t, f, q, []hash.Hash{n.idHash}, "revoked by F")
	})
}

// A retired set revoking the update that installed it, after a later update
// retired it. Item 29 judges the revocation over U's set, so it verifies.
// go's walk passes through a revoked link that has a live branch above it,
// so the head stands. ATTESTATION §5.3's literal pseudocode filters
// successors by is_attestation_live, which stops at the revoked link and
// answers the quorum entity's set: a retired set rolling the quorum back to
// its creation set. Routed to arch with go's DRAFT 11 packet.
func TestCompanionD11_ARetiredSetCannotRollTheChainBack(t *testing.T) {
	f, s := d11(t, 0x81, 0x82, 0x83, 0x84)
	s0, s1, s2, s3 := s[0], s[1], s[2], s[3]
	q := f.putQuorum(t, []hash.Hash{s0.idHash}, 1, types.SignerResolutionConcrete)
	u1 := f.publishQuorumUpdate(t, q, []hash.Hash{s1.idHash}, 1, nil, 0, s0)
	u2 := f.publishQuorumUpdate(t, q, []hash.Hash{s2.idHash}, 1, &u1, 0, s1)
	f.publishQuorumUpdate(t, q, []hash.Hash{s3.idHash}, 1, &u2, 0, s2)
	wantSet(t, f, q, []hash.Hash{s3.idHash}, "before")
	f.revoke(t, q, u2, s2)
	wantSet(t, f, q, []hash.Hash{s3.idHash}, "S2, retired by U3, revokes U2")
}

// Item 31: a fork determines no set. Q = [F1, F2], K = 2; U1 to [N] and
// U1′, also a first update, to [F1, F2] with a later not_before, both signed
// by F1 and F2 → quorum_chain_forked, at the quorum_id. Control: U1 alone →
// [N]. Red with ATTESTATION's (not_before, content_hash) tie-break, which
// answers U1′'s set.
func TestCompanionD11_AForkDeterminesNoSet(t *testing.T) {
	f, s := d11(t, 0x91, 0x92, 0x93)
	f1, f2, n := s[0], s[1], s[2]
	q := f.putQuorum(t, []hash.Hash{f1.idHash, f2.idHash}, 2, types.SignerResolutionConcrete)
	f.publishQuorumUpdate(t, q, []hash.Hash{n.idHash}, 1, nil, 0, f1, f2)
	wantSet(t, f, q, []hash.Hash{n.idHash}, "control: U1 alone")
	f.publishQuorumUpdate(t, q, []hash.Hash{f1.idHash, f2.idHash}, 2, nil, 5, f1, f2)
	_, _, err := f.q.CurrentSignerSet(q)
	var forked *QuorumChainForkedError
	if !errors.As(err, &forked) || forked.QuorumID != q || forked.ForkPoint != q {
		t.Fatalf("two verified first updates → %v; want quorum_chain_forked at the quorum_id", err)
	}
}

// Item 31, a fork above the first link, and one that is not a fork: a
// revoked branch is not live, so the other branch is the head.
func TestCompanionD11_AForkAboveALink(t *testing.T) {
	f, s := d11(t, 0xa1, 0xa2, 0xa3, 0xa4)
	m, n, x, y := s[0], s[1], s[2], s[3]
	q := f.putQuorum(t, []hash.Hash{m.idHash}, 1, types.SignerResolutionConcrete)
	u := f.publishQuorumUpdate(t, q, []hash.Hash{n.idHash}, 1, nil, 0, m)
	bx := f.publishQuorumUpdate(t, q, []hash.Hash{x.idHash}, 1, &u, 0, n)
	f.publishQuorumUpdate(t, q, []hash.Hash{y.idHash}, 1, &u, 1, n)
	_, _, err := f.q.CurrentSignerSet(q)
	var forked *QuorumChainForkedError
	if !errors.As(err, &forked) || forked.ForkPoint != u {
		t.Fatalf("two verified successors of U → %v; want quorum_chain_forked at U", err)
	}
	f.revoke(t, q, bx, x)
	wantSet(t, f, q, []hash.Hash{y.idHash}, "the X branch revoked by its own set")
}

// Item 31 at a write: an initial quorum:publish on a forked chain has no set
// to match, and answers 409 quorum_chain_forked (QUORUM §6.6, companion
// DRAFT 12 item 38). Red before 2026-11-02: 500 signer_set_resolve; then 409
// conflict until DRAFT 12 named the code. Control: the same publish before
// the fork, over the set U1 installs → 200.
func TestCompanionD11_PublishOnAForkIsAConflict(t *testing.T) {
	f, s := d11(t, 0xa1, 0xa2, 0xa3)
	f1, f2, n := s[0], s[1], s[2]
	q := f.putQuorum(t, []hash.Hash{f1.idHash, f2.idHash}, 2, types.SignerResolutionConcrete)
	f.publishQuorumUpdate(t, q, []hash.Hash{n.idHash}, 1, nil, 0, f1, f2)
	publish := func() *handler.Response {
		params, err := types.QuorumPublishRequestData{QuorumID: q, Signers: []hash.Hash{n.idHash}, Threshold: 1}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		resp, err := f.q.Handle(context.Background(), &handler.Request{
			Operation: "publish",
			Params:    params,
			Context:   &handler.HandlerContext{Origin: handler.OriginPeer, Store: f.cs, LocationIndex: f.li, Resource: namedQuorum(t, "publish", params)},
		})
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	if resp := publish(); resp.Status != 200 {
		t.Fatalf("control, no fork: publish → %d, want 200", resp.Status)
	}
	f.publishQuorumUpdate(t, q, []hash.Hash{f1.idHash, f2.idHash}, 2, nil, 5, f1, f2)
	resp := publish()
	e, _ := types.ErrorDataFromEntity(resp.Result)
	if resp.Status != 409 || e.Code != "quorum_chain_forked" {
		t.Fatalf("publish on a forked chain → %d %q, want 409 quorum_chain_forked", resp.Status, e.Code)
	}
}
