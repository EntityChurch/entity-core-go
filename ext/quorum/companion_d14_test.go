package quorum

import (
	"context"
	"errors"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/attestation"
)

// Companion DRAFT 14 items 41, 44 and 47: their §4 rows, in-process.

// bindPublishH is bindPublish with a published_handle.
func (f *fixture) bindPublishH(t *testing.T, q hash.Hash, signers []hash.Hash, threshold uint64, supersedes, handle *hash.Hash, signedBy ...signer) attestation.AttestationRef {
	t.Helper()
	props, _ := types.EncodeProperties(types.QuorumPublishProperties{Kind: types.KindQuorumPublish, Signers: signers, Threshold: threshold, PublishedHandle: handle})
	a := types.AttestationData{Attesting: q, Attested: q, Properties: props, Supersedes: supersedes}
	ent, err := a.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	f.cs.Put(ent)
	f.li.Set(QuorumEventPath(q, ent.ContentHash), ent.ContentHash)
	f.att.Index().Add(ent.ContentHash, a)
	for _, s := range signedBy {
		f.signTargetAt(t, s, ent.ContentHash)
	}
	return attestation.AttestationRef{Hash: ent.ContentHash, Data: a}
}

func (f *fixture) head(t *testing.T, q hash.Hash) (*attestation.AttestationRef, error) {
	t.Helper()
	return f.q.PublishHead(context.Background(), q, 0)
}

// A first publish, after an update. Q = [F]; P naming [F], signed by F →
// verifies. U → [N], signed by F → P does not verify at a reader that holds
// U. P′ superseding P, naming [N], signed by F and N → verifies, and is the
// head. Control: P″ superseding P, naming [N] with a different
// published_handle, signed by F only → does not verify — the row that fails
// a peer comparing C's fields without C's signatures (the reviewer's hole A).
func TestCompanionD14_AFirstPublishAfterAnUpdate(t *testing.T) {
	f, s := d11(t, 0xe1, 0xe2)
	fk, n := s[0], s[1]
	q := f.putQuorum(t, []hash.Hash{fk.idHash}, 1, types.SignerResolutionConcrete)
	h1, h2 := makeFakeHash(0xa1), makeFakeHash(0xa2)

	p := f.bindPublishH(t, q, []hash.Hash{fk.idHash}, 1, nil, &h1, fk)
	if !f.verifiesAsQuorum(p, q) {
		t.Fatal("P, naming [F] and signed by F, does not verify before the update")
	}
	f.publishQuorumUpdate(t, q, []hash.Hash{n.idHash}, 1, nil, 0, fk)
	wantSet(t, f, q, []hash.Hash{n.idHash}, "after U")
	if f.verifiesAsQuorum(p, q) {
		t.Fatal("P still verifies at a reader that holds U: it names a set the chain replaced")
	}
	if hd, err := f.head(t, q); err != nil || hd != nil {
		t.Fatalf("head after U, before a republish = %v (%v), want none", hd, err)
	}

	pp := f.bindPublishH(t, q, []hash.Hash{n.idHash}, 1, &p.Hash, &h1, fk, n)
	if !f.verifiesAsQuorum(pp, q) {
		t.Fatal("P′, naming [N] and signed by F and N, does not verify")
	}
	ppp := f.bindPublishH(t, q, []hash.Hash{n.idHash}, 1, &p.Hash, &h2, fk)
	if f.verifiesAsQuorum(ppp, q) {
		t.Fatal("control: P″ names C but carries only the retired set's signature, and verifies")
	}
	hd, err := f.head(t, q)
	if err != nil || hd == nil || hd.Hash != pp.Hash {
		t.Fatalf("head = %v (%v), want P′", hd, err)
	}
}

// A retired set's chain does not verify. After U → [N], F signs a first
// publish P1 naming [F] and then a successor P2 naming [X] → neither
// verifies at a reader that holds U. Control: at a reader that holds no
// update, both verify — first-contact trust, pinned rather than hidden.
//
// This is the one verdict that changed in DRAFT 14: DRAFT 13 judged P2 over
// P1's snapshot whether or not P1 verified, so P2 verified here.
func TestCompanionD14_ARetiredSetsChainDoesNotVerify(t *testing.T) {
	build := func(withUpdate bool) (*fixture, hash.Hash, attestation.AttestationRef, attestation.AttestationRef) {
		f, s := d11(t, 0xe3, 0xe4, 0xe5)
		fk, n, x := s[0], s[1], s[2]
		q := f.putQuorum(t, []hash.Hash{fk.idHash}, 1, types.SignerResolutionConcrete)
		if withUpdate {
			f.publishQuorumUpdate(t, q, []hash.Hash{n.idHash}, 1, nil, 0, fk)
		}
		p1 := f.bindPublishH(t, q, []hash.Hash{fk.idHash}, 1, nil, nil, fk)
		p2 := f.bindPublishH(t, q, []hash.Hash{x.idHash}, 1, &p1.Hash, nil, fk)
		return f, q, p1, p2
	}

	f, q, p1, p2 := build(true)
	if f.verifiesAsQuorum(p1, q) {
		t.Fatal("the retired set's first publish verifies at a reader that holds U")
	}
	if f.verifiesAsQuorum(p2, q) {
		t.Fatal("the retired set's successor verifies at a reader that holds U: a successor was judged over a predecessor that does not verify")
	}

	f, q, p1, p2 = build(false)
	if !f.verifiesAsQuorum(p1, q) || !f.verifiesAsQuorum(p2, q) {
		t.Fatal("control: at a reader that holds no update, the chain does not verify")
	}
}

// Two heads determine nothing. Two publishes that both verify and supersede
// one publish → the publish chain has no head, including when both name the
// same set. And two first publishes that both verify are a fork too.
func TestCompanionD14_TwoHeadsDetermineNothing(t *testing.T) {
	t.Run("two successors of one publish, naming the same set", func(t *testing.T) {
		f, s := d11(t, 0xe6)
		fk := s[0]
		q := f.putQuorum(t, []hash.Hash{fk.idHash}, 1, types.SignerResolutionConcrete)
		h1, h2 := makeFakeHash(0xb1), makeFakeHash(0xb2)
		p0 := f.bindPublishH(t, q, []hash.Hash{fk.idHash}, 1, nil, nil, fk)
		a := f.bindPublishH(t, q, []hash.Hash{fk.idHash}, 1, &p0.Hash, &h1, fk)
		b := f.bindPublishH(t, q, []hash.Hash{fk.idHash}, 1, &p0.Hash, &h2, fk)
		if !f.verifiesAsQuorum(a, q) || !f.verifiesAsQuorum(b, q) {
			t.Fatal("fixture: both successors should verify")
		}
		var fork *PublishChainForkedError
		if hd, err := f.head(t, q); hd != nil || !errors.As(err, &fork) {
			t.Fatalf("head = %v (%v), want a publish-chain fork", hd, err)
		}
	})
	t.Run("two first publishes", func(t *testing.T) {
		f, s := d11(t, 0xe7)
		fk := s[0]
		q := f.putQuorum(t, []hash.Hash{fk.idHash}, 1, types.SignerResolutionConcrete)
		h1, h2 := makeFakeHash(0xb3), makeFakeHash(0xb4)
		f.bindPublishH(t, q, []hash.Hash{fk.idHash}, 1, nil, &h1, fk)
		f.bindPublishH(t, q, []hash.Hash{fk.idHash}, 1, nil, &h2, fk)
		var fork *PublishChainForkedError
		if hd, err := f.head(t, q); hd != nil || !errors.As(err, &fork) {
			t.Fatalf("head = %v (%v), want a publish-chain fork", hd, err)
		}
	})
	t.Run("control: one successor is the head", func(t *testing.T) {
		f, s := d11(t, 0xe8)
		fk := s[0]
		q := f.putQuorum(t, []hash.Hash{fk.idHash}, 1, types.SignerResolutionConcrete)
		p0 := f.bindPublishH(t, q, []hash.Hash{fk.idHash}, 1, nil, nil, fk)
		a := f.bindPublishH(t, q, []hash.Hash{fk.idHash}, 1, &p0.Hash, nil, fk)
		if hd, err := f.head(t, q); err != nil || hd == nil || hd.Hash != a.Hash {
			t.Fatalf("head = %v (%v), want the successor", hd, err)
		}
	})
}

// A revoked predecessor carries nothing above it (clause 2's "that the
// quorum has not revoked"). Q = [F]; P0 naming [F] signed by F; a revocation
// of P0 signed by F; P1 superseding P0, naming [X], signed by F → P1 does not
// verify. Control: without the revocation it does.
func TestCompanionD14_ARevokedPredecessorCarriesNothing(t *testing.T) {
	build := func(revoked bool) (*fixture, hash.Hash, attestation.AttestationRef) {
		f, s := d11(t, 0xe9, 0xea)
		fk, x := s[0], s[1]
		q := f.putQuorum(t, []hash.Hash{fk.idHash}, 1, types.SignerResolutionConcrete)
		p0 := f.bindPublishH(t, q, []hash.Hash{fk.idHash}, 1, nil, nil, fk)
		if revoked {
			f.revoke(t, q, p0.Hash, fk)
		}
		return f, q, f.bindPublishH(t, q, []hash.Hash{x.idHash}, 1, &p0.Hash, nil, fk)
	}
	if f, q, p1 := build(true); f.verifiesAsQuorum(p1, q) {
		t.Fatal("a successor of a publish the quorum revoked verifies")
	}
	if f, q, p1 := build(false); !f.verifiesAsQuorum(p1, q) {
		t.Fatal("control: the successor of an unrevoked verifying publish does not verify")
	}
}

// What a keeper keeps for a superseding publish that names C: its
// predecessor's keys as written, and C's (item 41, "who reads it").
func TestCompanionD14_TheKeeperKeepsBothSetsForAPublishNamingC(t *testing.T) {
	f, s := d11(t, 0xeb, 0xec)
	fk, n := s[0], s[1]
	q := f.putQuorum(t, []hash.Hash{fk.idHash}, 1, types.SignerResolutionConcrete)
	p := f.bindPublishH(t, q, []hash.Hash{fk.idHash}, 1, nil, nil, fk)
	f.publishQuorumUpdate(t, q, []hash.Hash{n.idHash}, 1, nil, 0, fk)
	props, _ := types.EncodeProperties(types.QuorumPublishProperties{Kind: types.KindQuorumPublish, Signers: []hash.Hash{n.idHash}, Threshold: 1})
	pp := types.AttestationData{Attesting: q, Attested: q, Properties: props, Supersedes: &p.Hash}
	if got := f.q.entitledSigners(pp, nil); !sameSigners(got, []hash.Hash{fk.idHash, n.idHash}) {
		t.Fatalf("entitled signers = %v, want the predecessor's [F] and C's [N]", got)
	}
	props, _ = types.EncodeProperties(types.QuorumPublishProperties{Kind: types.KindQuorumPublish, Signers: []hash.Hash{fk.idHash}, Threshold: 1})
	first := types.AttestationData{Attesting: q, Attested: q, Properties: props}
	if got := f.q.entitledSigners(first, nil); len(got) != 0 {
		t.Fatalf("control: a first publish naming a set that is not C entitles %v, want nobody", got)
	}
}

// quorumOp sends op with a resource naming targets (none: no resource).
func (f *fixture) quorumOp(t *testing.T, op string, params entity.Entity, targets ...string) (uint, string, *handler.Response) {
	t.Helper()
	var res *types.ResourceTarget
	if len(targets) > 0 {
		res = &types.ResourceTarget{Targets: targets}
	}
	resp, err := f.q.Handle(context.Background(), &handler.Request{Operation: op, Params: params,
		Context: &handler.HandlerContext{Origin: handler.OriginPeer, Store: f.cs, LocationIndex: f.li, LocalPeerID: d14Peer, Resource: res}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status == 200 {
		return 200, "", resp
	}
	e, _ := types.ErrorDataFromEntity(resp.Result)
	return resp.Status, e.Code, resp
}

const d14Peer = crypto.PeerID("12D3KooWD14LocalPeer")

// What :publish and :update name (item 44): a resource naming a different
// quorum than params.quorum_id → 400 invalid_request. Control: the quorum's
// own path, relative or absolute → 200. And core §3.3's cardinality applies:
// no resource → 400 path_required.
func TestCompanionD14_UpdateAndPublishNameTheQuorum(t *testing.T) {
	f, s := d11(t, 0xed, 0xee)
	fk, n := s[0], s[1]
	q := f.putQuorum(t, []hash.Hash{fk.idHash}, 1, types.SignerResolutionConcrete)
	other := f.putQuorum(t, []hash.Hash{n.idHash}, 1, types.SignerResolutionConcrete)
	upd, _ := types.QuorumUpdateRequestData{QuorumID: q, NewSigners: []hash.Hash{n.idHash}, NewThreshold: 1}.ToEntity()
	pub, _ := types.QuorumPublishRequestData{QuorumID: q, Signers: []hash.Hash{fk.idHash}, Threshold: 1}.ToEntity()
	for _, c := range []struct {
		op     string
		params entity.Entity
	}{{"publish", pub}, {"update", upd}} {
		if st, code, _ := f.quorumOp(t, c.op, c.params, QuorumPath(other)); st != 400 || code != "invalid_request" {
			t.Fatalf("%s naming another quorum → %d %q, want 400 invalid_request", c.op, st, code)
		}
		if st, code, _ := f.quorumOp(t, c.op, c.params, QuorumEventPath(q, makeFakeHash(0xc1))); st != 400 || code != "invalid_request" {
			t.Fatalf("%s naming an event path → %d %q, want 400 invalid_request", c.op, st, code)
		}
		if st, code, _ := f.quorumOp(t, c.op, c.params); st != 400 || code != "path_required" {
			t.Fatalf("%s with no resource → %d %q, want 400 path_required", c.op, st, code)
		}
		if st, code, _ := f.quorumOp(t, c.op, c.params, "/"+string(d14Peer)+"/"+QuorumPath(q)); st != 200 {
			t.Fatalf("control: %s naming the quorum, absolute → %d %q, want 200", c.op, st, code)
		}
	}
	// The relative spelling, on a fresh quorum (the publish above is bound).
	q2 := f.putQuorum(t, []hash.Hash{n.idHash}, 1, types.SignerResolutionConcrete)
	pub2, _ := types.QuorumPublishRequestData{QuorumID: q2, Signers: []hash.Hash{n.idHash}, Threshold: 1}.ToEntity()
	if st, code, _ := f.quorumOp(t, "publish", pub2, QuorumPath(q2)); st != 200 {
		t.Fatalf("control: publish naming the quorum, relative → %d %q, want 200", st, code)
	}
}

// QUORUM's codes (item 47). :update naming an absent quorum → 404
// quorum_not_found. A quorum in an unregistered mode: :publish → 400
// quorum_resolver_unavailable; :verify → 200 {valid: false, signed_by: [],
// reason: "quorum_resolver_unavailable"}. Before 2026-11-03 :publish answered
// 500 internal_error and :verify 404 quorum_not_found for a quorum it held.
func TestCompanionD14_QuorumsCodes(t *testing.T) {
	f, s := d11(t, 0xef)
	fk := s[0]
	absent := makeFakeHash(0xc2)
	upd, _ := types.QuorumUpdateRequestData{QuorumID: absent, NewSigners: []hash.Hash{fk.idHash}, NewThreshold: 1}.ToEntity()
	if st, code, _ := f.quorumOp(t, "update", upd, QuorumPath(absent)); st != 404 || code != "quorum_not_found" {
		t.Fatalf("update of an absent quorum → %d %q, want 404 quorum_not_found", st, code)
	}
	ver, _ := types.QuorumVerifyRequestData{QuorumID: absent, EntityHash: makeFakeHash(0xc3)}.ToEntity()
	if st, code, _ := f.quorumOp(t, "verify", ver); st != 404 || code != "quorum_not_found" {
		t.Fatalf("verify of an absent quorum → %d %q, want 404 quorum_not_found", st, code)
	}

	g := f.putQuorum(t, []hash.Hash{fk.idHash}, 1, "unregistered-mode")
	pub, _ := types.QuorumPublishRequestData{QuorumID: g, Signers: []hash.Hash{fk.idHash}, Threshold: 1}.ToEntity()
	if st, code, _ := f.quorumOp(t, "publish", pub, QuorumPath(g)); st != 400 || code != "quorum_resolver_unavailable" {
		t.Fatalf("publish in an unregistered mode → %d %q, want 400 quorum_resolver_unavailable", st, code)
	}
	ver, _ = types.QuorumVerifyRequestData{QuorumID: g, EntityHash: makeFakeHash(0xc4)}.ToEntity()
	st, code, resp := f.quorumOp(t, "verify", ver)
	if st != 200 {
		t.Fatalf("verify in an unregistered mode → %d %q, want 200", st, code)
	}
	r, err := types.QuorumVerifyResultDataFromEntity(resp.Result)
	if err != nil || r.Valid || r.SignedBy == nil || len(r.SignedBy) != 0 || r.Reason != types.QuorumVerifyReasonResolverUnavailable {
		t.Fatalf("verify in an unregistered mode = %+v (%v), want {valid: false, signed_by: [], reason: quorum_resolver_unavailable}", r, err)
	}
}
