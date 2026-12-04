package quorum

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// revokeSuperseding binds a revocation of target stated by attesting that
// also carries supersedes, signed by signedBy.
func (f *fixture) revokeSuperseding(t *testing.T, attesting, target, supersedes hash.Hash, signedBy ...signer) hash.Hash {
	t.Helper()
	a := types.AttestationData{
		Attesting: attesting, Attested: target, Supersedes: &supersedes,
		Properties: revocationProps(t),
	}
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

// G-A1 (go's audit of 2026-11-06, §1 "T-1b, go-only"): QUORUM §4.4 takes a
// revocation's `about` from `attested`, never from `supersedes`, so a
// revocation of an own event E is judged by the set E puts in effect (case
// 3). Fixture Q{a} → U1{b} → U2{c}. A revocation of U2 signed by retired b
// and carrying `supersedes: U1` was judged by U1's set {b}, verified, and —
// final by item 33 — rolled the quorum back to [b] for good. Red before
// the fix: CurrentSignerSet = [b].
func TestRevocationOfAnOwnEventIsJudgedByThatEventsSet(t *testing.T) {
	chain := func(seed byte) (*fixture, hash.Hash, []signer, hash.Hash, hash.Hash) {
		f, s := d11(t, seed, seed+1, seed+2)
		q := f.putQuorum(t, []hash.Hash{s[0].idHash}, 1, types.SignerResolutionConcrete)
		u1 := f.publishQuorumUpdate(t, q, []hash.Hash{s[1].idHash}, 1, nil, 0, s[0])
		u2 := f.publishQuorumUpdate(t, q, []hash.Hash{s[2].idHash}, 1, &u1, 0, s[1])
		wantSet(t, f, q, []hash.Hash{s[2].idHash}, "Q{a} → U1{b} → U2{c}")
		return f, q, s, u1, u2
	}
	t.Run("a retired set's revocation of U2 carrying supersedes U1 is refused", func(t *testing.T) {
		f, q, s, u1, u2 := chain(0xe1)
		f.revokeSuperseding(t, q, u2, u1, s[1])
		wantSet(t, f, q, []hash.Hash{s[2].idHash}, "b revokes U2 with supersedes: U1")
	})
	t.Run("a retired set's revocation of U2 without supersedes is refused", func(t *testing.T) {
		f, q, s, _, u2 := chain(0xe5)
		f.revoke(t, q, u2, s[1])
		wantSet(t, f, q, []hash.Hash{s[2].idHash}, "b revokes U2")
	})
	t.Run("control: the set U2 installs revokes it", func(t *testing.T) {
		f, q, s, _, u2 := chain(0xe9)
		f.revoke(t, q, u2, s[2])
		wantSet(t, f, q, []hash.Hash{s[1].idHash}, "c revokes U2")
	})
	t.Run("control: the set U2 installs revokes it, supersedes U1 carried", func(t *testing.T) {
		f, q, s, u1, u2 := chain(0xed)
		f.revokeSuperseding(t, q, u2, u1, s[2])
		wantSet(t, f, q, []hash.Hash{s[1].idHash}, "c revokes U2 with supersedes: U1")
	})
}
