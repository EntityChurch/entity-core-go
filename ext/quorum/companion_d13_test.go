package quorum

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/attestation"
)

// Companion DRAFT 13 item 41: a quorum-publish names keys, and nothing
// resolves it. Its three §4 rows, in-process.

// bindPublish binds a quorum-publish of q naming signers, superseding
// supersedes when non-nil, signed by signedBy.
func (f *fixture) bindPublish(t *testing.T, q hash.Hash, signers []hash.Hash, threshold uint64, supersedes *hash.Hash, signedBy ...signer) attestation.AttestationRef {
	t.Helper()
	props, _ := types.EncodeProperties(types.QuorumPublishProperties{Kind: types.KindQuorumPublish, Signers: signers, Threshold: threshold})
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

func (f *fixture) verifiesAsQuorum(ref attestation.AttestationRef, q hash.Hash) bool {
	return f.q.verifiedAs(context.Background(), f.cs, f.li, ref, q, 0)
}

func (f *fixture) publishOp(t *testing.T, q hash.Hash, signers []hash.Hash, threshold uint64) (uint, string) {
	t.Helper()
	params, err := types.QuorumPublishRequestData{QuorumID: q, Signers: signers, Threshold: threshold}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	resp, err := f.q.Handle(context.Background(), &handler.Request{Operation: "publish", Params: params,
		Context: &handler.HandlerContext{Origin: handler.OriginPeer, Store: f.cs, LocationIndex: f.li, Resource: namedQuorum(t, "publish", params)}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status == 200 {
		return 200, ""
	}
	e, _ := types.ErrorDataFromEntity(resp.Result)
	return resp.Status, e.Code
}

// A first publish is judged by the current set. Q = [F], U to [N] signed by
// F; a first publish naming [N], signed by N → quorum:publish answers 200,
// and the publish verifies as Q's statement. Control: the same publish
// signed by F → not Q's. Red before 2026-11-03: ownEventSet judged a first
// publish over the quorum entity's set [F], so every correctly signed first
// publish of an updated quorum was refused (arch's 11-03-a §2a).
func TestCompanionD13_AFirstPublishIsJudgedByTheCurrentSet(t *testing.T) {
	f, s := d11(t, 0xd1, 0xd2)
	fs, n := s[0], s[1]
	q := f.putQuorum(t, []hash.Hash{fs.idHash}, 1, types.SignerResolutionConcrete)
	f.publishQuorumUpdate(t, q, []hash.Hash{n.idHash}, 1, nil, 0, fs)
	wantSet(t, f, q, []hash.Hash{n.idHash}, "after U")

	if status, code := f.publishOp(t, q, []hash.Hash{n.idHash}, 1); status != 200 {
		t.Fatalf("quorum:publish naming the current set → %d %q, want 200", status, code)
	}
	if p := f.bindPublish(t, q, []hash.Hash{n.idHash}, 1, nil, n); !f.verifiesAsQuorum(p, q) {
		t.Fatal("a first publish signed by the current set does not verify as the quorum's")
	}
	if p := f.bindPublish(t, q, []hash.Hash{n.idHash, n.idHash}, 1, nil, fs); f.verifiesAsQuorum(p, q) {
		t.Fatal("control: a first publish signed by the set U replaced verifies as the quorum's")
	}
}

// The initial publish compares sets. Q = [A, B], K = 2; signers [B, A] → 200.
// Control: signers [A] → 400 with its default code, invalid_request (item 38:
// QUORUM §6.6 defines no code for it). Red before 2026-11-03: an ordered
// comparison refused the permutation, and a mismatch was publish_mismatch.
func TestCompanionD13_TheInitialPublishComparesSets(t *testing.T) {
	f, s := d11(t, 0xd3, 0xd4)
	a, b := s[0], s[1]
	q := f.putQuorum(t, []hash.Hash{a.idHash, b.idHash}, 2, types.SignerResolutionConcrete)
	if status, code := f.publishOp(t, q, []hash.Hash{b.idHash, a.idHash}, 2); status != 200 {
		t.Fatalf("signers [B, A] → %d %q, want 200", status, code)
	}
	if status, code := f.publishOp(t, q, []hash.Hash{a.idHash}, 1); status != 400 || code != "invalid_request" {
		t.Fatalf("signers [A] → %d %q, want 400 invalid_request", status, code)
	}
	if status, code := f.publishOp(t, q, []hash.Hash{a.idHash, b.idHash}, 1); status != 400 || code != "invalid_request" {
		t.Fatalf("threshold 1 of K = 2 → %d %q, want 400 invalid_request", status, code)
	}
}

// A publish is not resolved again. An identity-resolved G = [I1, I2], K = 2,
// with controllers C1 and C2; a first publish naming [C1, C2], then a
// superseding publish signed by C1 and C2 → it verifies as G's. Control:
// signed by C1 alone → not. The resolver answers a member with its
// controller and anything else with nothing, as identity's does for a key
// that has no controller. Red before 2026-11-03: signerSetInEffect resolved
// the first publish's [C1, C2] again, voided both slots, and nothing
// superseded it (arch's 11-03-a §2c; item 39's failure).
func TestCompanionD13_APublishIsNotResolvedAgain(t *testing.T) {
	f, s := d11(t, 0xd5, 0xd6)
	c1, c2 := s[0], s[1]
	i1, i2 := makeFakeHash(0xe1), makeFakeHash(0xe2)
	ctrl := map[hash.Hash]hash.Hash{i1: c1.idHash, i2: c2.idHash}
	if err := f.q.RegisterResolver(types.SignerResolutionIdentityResolved, func(_ context.Context, ref hash.Hash, _ store.ContentStore, _ store.LocationIndex, _ uint64) (hash.Hash, error) {
		return ctrl[ref], nil
	}); err != nil {
		t.Fatal(err)
	}
	g := f.putQuorum(t, []hash.Hash{i1, i2}, 2, types.SignerResolutionIdentityResolved)
	wantSet(t, f, g, []hash.Hash{c1.idHash, c2.idHash}, "resolved")

	if status, code := f.publishOp(t, g, []hash.Hash{c1.idHash, c2.idHash}, 2); status != 200 {
		t.Fatalf("initial publish naming the resolved set → %d %q, want 200", status, code)
	}
	p1 := f.bindPublish(t, g, []hash.Hash{c1.idHash, c2.idHash}, 2, nil, c1, c2)
	if !f.verifiesAsQuorum(p1, g) {
		t.Fatal("the first publish, signed by the resolved set, does not verify")
	}
	if p2 := f.bindPublish(t, g, []hash.Hash{c1.idHash, c2.idHash}, 2, &p1.Hash, c1, c2); !f.verifiesAsQuorum(p2, g) {
		t.Fatal("a superseding publish signed by the snapshot's keys does not verify: the snapshot was resolved again")
	}
	if p3 := f.bindPublish(t, g, []hash.Hash{c1.idHash}, 1, &p1.Hash, c1); f.verifiesAsQuorum(p3, g) {
		t.Fatal("control: a superseding publish signed by one of K = 2 snapshot keys verifies")
	}
}

// namedQuorum is the resource a caller sends with :update or :publish: the
// quorum's path (companion DRAFT 14 item 44). Nil for any other operation.
func namedQuorum(t *testing.T, op string, params entity.Entity) *types.ResourceTarget {
	t.Helper()
	var q hash.Hash
	switch op {
	case "update":
		b, err := types.QuorumUpdateRequestDataFromEntity(params)
		if err != nil {
			t.Fatal(err)
		}
		q = b.QuorumID
	case "publish":
		b, err := types.QuorumPublishRequestDataFromEntity(params)
		if err != nil {
			t.Fatal(err)
		}
		q = b.QuorumID
	default:
		return nil
	}
	return &types.ResourceTarget{Targets: []string{QuorumPath(q)}}
}
