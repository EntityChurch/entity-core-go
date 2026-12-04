package quorum

import (
	"context"
	"errors"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Companion DRAFT 12 item 33: a quorum's revocation of its own event is
// final. Q = [F], U to [N], a revocation R of U signed by N → F's set. Then a
// revocation of R signed by N, and a successor of R signed by N → F's set
// still. And by construction, not by the resolution bound: the set that
// would judge a statement about R is never resolved. Red before DRAFT 12:
// signerSetInEffect fell through to current_signer_set(Q), which walked back
// into R's liveness and ended only at the bound.
func TestCompanionD12_AQuorumsOwnRevocationIsFinal(t *testing.T) {
	f, s := d11(t, 0xc1, 0xc2)
	fk, n := s[0], s[1]
	q := f.putQuorum(t, []hash.Hash{fk.idHash}, 1, types.SignerResolutionConcrete)
	u := f.publishQuorumUpdate(t, q, []hash.Hash{n.idHash}, 1, nil, 0, fk)
	r := f.revoke(t, q, u, n)
	wantSet(t, f, q, []hash.Hash{fk.idHash}, "R, signed by N")

	f.revoke(t, q, r, n)
	wantSet(t, f, q, []hash.Hash{fk.idHash}, "a revocation of R, signed by N")

	succ := f.publishQuorumUpdate(t, q, []hash.Hash{n.idHash}, 1, &r, 0, n)
	wantSet(t, f, q, []hash.Hash{fk.idHash}, "a successor of R, signed by N")

	for _, about := range []types.AttestationData{
		{Attesting: q, Attested: r, Properties: revocationProps(t)},
		mustLoad(t, f, succ),
	} {
		_, _, err := f.q.signerSetInEffect(context.Background(), f.cs, f.li, q, about, 0)
		if !errors.Is(err, ErrOwnRevocationIsFinal) {
			t.Fatalf("set for a statement about R → %v; want ErrOwnRevocationIsFinal, before any set is resolved", err)
		}
	}
}

// Control for item 33's field test: a quorum's revocation of something that
// is not one of its own events (a cert it attested) is not final, and a
// statement about it is judged over current_signer_set as before.
func TestCompanionD12_ARevocationOfANonEventIsNotFinal(t *testing.T) {
	f, s := d11(t, 0xc3, 0xc4)
	fk, x := s[0], s[1]
	q := f.putQuorum(t, []hash.Hash{fk.idHash}, 1, types.SignerResolutionConcrete)
	r := f.revoke(t, q, x.idHash, fk)
	if _, _, err := f.q.signerSetInEffect(context.Background(), f.cs, f.li, q,
		types.AttestationData{Attesting: q, Attested: r, Properties: revocationProps(t)}, 0); err != nil {
		t.Fatalf("set for a statement about a non-event revocation → %v; want current_signer_set", err)
	}
}

// Item 32: a chain of three is walked to its head, and a retired set cannot
// roll it back. Control, on a fresh chain: S3 revoking U3, the update that
// installed it → S2. On the chain that already carries S2's revocation of
// U2, the same handback answers S1: S2's revocation is final (item 33) and
// takes effect once every later set has handed back past it — the row's
// control is only S2 when run on its own chain.
func TestCompanionD12_AChainOfThreeIsWalkedToItsHead(t *testing.T) {
	chain := func(seed byte) (*fixture, hash.Hash, []signer, []hash.Hash) {
		f, s := d11(t, seed, seed+1, seed+2, seed+3)
		q := f.putQuorum(t, []hash.Hash{s[0].idHash}, 1, types.SignerResolutionConcrete)
		u1 := f.publishQuorumUpdate(t, q, []hash.Hash{s[1].idHash}, 1, nil, 0, s[0])
		u2 := f.publishQuorumUpdate(t, q, []hash.Hash{s[2].idHash}, 1, &u1, 0, s[1])
		u3 := f.publishQuorumUpdate(t, q, []hash.Hash{s[3].idHash}, 1, &u2, 0, s[2])
		wantSet(t, f, q, []hash.Hash{s[3].idHash}, "U1 → U2 → U3")
		return f, q, s, []hash.Hash{u1, u2, u3}
	}
	t.Run("a retired set cannot roll it back", func(t *testing.T) {
		f, q, s, u := chain(0xc5)
		f.revoke(t, q, u[1], s[2])
		wantSet(t, f, q, []hash.Hash{s[3].idHash}, "S2 revokes U2")
		f.revoke(t, q, u[2], s[3])
		wantSet(t, f, q, []hash.Hash{s[1].idHash}, "then S3 revokes U3: S2's revocation now counts")
	})
	t.Run("control: S3 hands back", func(t *testing.T) {
		f, q, s, u := chain(0xd5)
		f.revoke(t, q, u[2], s[3])
		wantSet(t, f, q, []hash.Hash{s[2].idHash}, "S3 revokes U3")
	})
}

// Item 38 at the read: quorum:verify on a forked chain answers 200 with
// valid: false, signed_by: [] and reason quorum_chain_forked. Control: the
// same chain unforked → valid with no reason. signed_by is required on the
// wire (QUORUM §6.4); go omitted it when empty until DRAFT 12.
func TestCompanionD12_VerifyOnAForkGivesAReason(t *testing.T) {
	f, s := d11(t, 0xc9, 0xca, 0xcb)
	f1, f2, n := s[0], s[1], s[2]
	q := f.putQuorum(t, []hash.Hash{f1.idHash, f2.idHash}, 2, types.SignerResolutionConcrete)
	f.publishQuorumUpdate(t, q, []hash.Hash{n.idHash}, 1, nil, 0, f1, f2)
	stmt := f.publishQuorumUpdate(t, q, []hash.Hash{n.idHash}, 1, nil, 0) // any entity N can sign
	f.signTargetAt(t, n, stmt)
	verify := func() types.QuorumVerifyResultData {
		t.Helper()
		params, err := types.QuorumVerifyRequestData{QuorumID: q, EntityHash: stmt}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		resp, err := f.q.Handle(context.Background(), &handler.Request{
			Operation: "verify", Params: params,
			Context: &handler.HandlerContext{Origin: handler.OriginPeer, Store: f.cs, LocationIndex: f.li},
		})
		if err != nil || resp.Status != 200 {
			t.Fatalf("verify → %v %v; want 200", resp, err)
		}
		vr, err := types.QuorumVerifyResultDataFromEntity(resp.Result)
		if err != nil {
			t.Fatal(err)
		}
		if vr.SignedBy == nil {
			t.Fatalf("verify result has no signed_by; it is required, [] when empty")
		}
		return vr
	}
	if vr := verify(); !vr.Valid || vr.Reason != "" {
		t.Fatalf("control, no fork: %+v; want valid with no reason", vr)
	}
	f.publishQuorumUpdate(t, q, []hash.Hash{f1.idHash, f2.idHash}, 2, nil, 5, f1, f2)
	if vr := verify(); vr.Valid || vr.Reason != types.QuorumVerifyReasonChainForked || len(vr.SignedBy) != 0 {
		t.Fatalf("forked: %+v; want valid false, signed_by [], reason quorum_chain_forked", vr)
	}
}

func revocationProps(t *testing.T) map[string]cbor.RawMessage {
	t.Helper()
	p, err := types.EncodeProperties(struct {
		Kind string `cbor:"kind"`
	}{Kind: types.KindRevocation})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func mustLoad(t *testing.T, f *fixture, h hash.Hash) types.AttestationData {
	t.Helper()
	a, err := loadAttestationFromStore(f.cs, h)
	if err != nil {
		t.Fatal(err)
	}
	return a
}
