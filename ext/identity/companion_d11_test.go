package identity

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/quorum"
)

// Companion DRAFT 11 item 29 through IDENTITY's identity-resolved resolver,
// the shape a running peer has.

// controlled is an identity: a concrete 1-of-1 quorum over key k, and a
// controller cert for ctrl signed by k.
func (f *d10) controlled(seed byte, ctrlSeed byte) (quorumID hash.Hash, ctrlKey crypto.Keypair, ctrl entity.Entity) {
	k, kID := f.key(seed)
	quorumID = f.quorum(types.QuorumData{Signers: []hash.Hash{kID.ContentHash}, Threshold: 1})
	ctrlKey, ctrl = f.key(ctrlSeed)
	cert := f.put(makeIdentityCert(quorumID, ctrl.ContentHash, types.FunctionController, types.ModePublic))
	f.sign(k, kID, cert)
	return quorumID, ctrlKey, ctrl
}

// groupStatement is an attestation stated by group, signed by each key.
func (f *d10) groupStatement(group hash.Hash, subjectSeed byte, signers ...struct {
	kp crypto.Keypair
	id entity.Entity
}) hash.Hash {
	_, subject := f.key(subjectSeed)
	h := f.put(makeIdentityCert(group, subject.ContentHash, types.FunctionAgent, types.ModePublic))
	for _, s := range signers {
		f.sign(s.kp, s.id, h)
	}
	return h
}

type keyed = struct {
	kp crypto.Keypair
	id entity.Entity
}

// A foreign successor is not judged (item 29). G = [I], identity-resolved;
// an unsigned {attesting: G, supersedes: C}, C being I's controller cert →
// the peer answers, and a statement signed by C's controller verifies as
// G's. Entitlement excludes the successor before any verifier runs. Red with
// the verifier run first: G's resolution re-entered through the successor.
func TestCompanionD11_AForeignSuccessorIsNotJudged(t *testing.T) {
	f := newD10(t)
	member, ck, ctrl := f.controlled(0xc1, 0xc2)
	group := f.quorum(types.QuorumData{Signers: []hash.Hash{member}, Threshold: 1,
		SignerResolution: types.SignerResolutionIdentityResolved, Name: "g"})
	certs := f.att.Index().FindByAttesting(member)
	if len(certs) != 1 {
		t.Fatalf("fixture: %d certs by the member", len(certs))
	}
	junk := makeIdentityCert(group, ctrl.ContentHash, types.FunctionController, types.ModePublic)
	junk.Supersedes = &certs[0]
	f.put(junk)
	st := f.groupStatement(group, 0xc3, keyed{ck, ctrl})
	if got := f.verify(st); !got.Valid {
		t.Fatalf("a statement signed by the member's controller → %+v, want valid as G's", got)
	}
}

// A diamond is not a cycle (item 29). G = [I1, I2], K = 2, identity-resolved,
// where I1 and I2 are each an identity-resolved quorum over the same identity
// J, so J's resolution is reached twice within one call → both members
// resolve, and G's statement signed by both controllers verifies. Red with
// "visited" meaning "ever reached" rather than "in progress".
func TestCompanionD11_ADiamondIsNotACycle(t *testing.T) {
	f := newD10(t)
	j, jck, jctrl := f.controlled(0xd1, 0xd2)
	side := func(name string, ctrlSeed byte) (hash.Hash, crypto.Keypair, entity.Entity) {
		i := f.quorum(types.QuorumData{Signers: []hash.Hash{j}, Threshold: 1,
			SignerResolution: types.SignerResolutionIdentityResolved, Name: name})
		ck, c := f.key(ctrlSeed)
		cert := f.put(makeIdentityCert(i, c.ContentHash, types.FunctionController, types.ModePublic))
		f.sign(jck, jctrl, cert)
		return i, ck, c
	}
	i1, k1, c1 := side("i1", 0xd3)
	i2, k2, c2 := side("i2", 0xd4)
	group := f.quorum(types.QuorumData{Signers: []hash.Hash{i1, i2}, Threshold: 2,
		SignerResolution: types.SignerResolutionIdentityResolved, Name: "g"})
	signers, _, err := f.q.CurrentSignerSet(group)
	if err != nil || len(signers) != 2 {
		t.Fatalf("G → %v, %v; want both members' controllers", signers, err)
	}
	st := f.groupStatement(group, 0xd5, keyed{k1, c1}, keyed{k2, c2})
	if got := f.verify(st); !got.Valid {
		t.Fatalf("G's statement signed by both controllers → %+v, want valid", got)
	}
}

// A failing member voids its slot (item 29). [A, B], K = 1,
// identity-resolved, with A's resolution too deep: A is the top of a chain
// of identity-resolved quorums, each one's controller signed by the
// controller of the one beneath → B's statement verifies as the quorum's,
// and nothing verifies as a quorum whose only member is A. Control: a
// shallow A resolves, and its controller's statement verifies. Red with
// §5.2's error at the set, which made one deep member veto the pair.
// (A literal resolver cycle cannot be built through content-addressed
// signer lists; TestTV_Q_V_IDENTITY_2_AFailingMemberVoidsOnlyItsSlot drives
// one through a synthetic resolver.)
func TestCompanionD11_AFailingMemberVoidsItsSlot(t *testing.T) {
	f := newD10(t)
	chain := func(levels int, seed byte) (hash.Hash, crypto.Keypair, entity.Entity) {
		top, ck, c := f.controlled(seed, seed+1)
		for i := 0; i < levels; i++ {
			next := f.quorum(types.QuorumData{Signers: []hash.Hash{top}, Threshold: 1,
				SignerResolution: types.SignerResolutionIdentityResolved, Name: string(rune('a'+i)) + string(rune(seed))})
			nk, nc := f.key(seed + 2 + byte(i))
			cert := f.put(makeIdentityCert(next, nc.ContentHash, types.FunctionController, types.ModePublic))
			f.sign(ck, c, cert)
			top, ck, c = next, nk, nc
		}
		return top, ck, c
	}
	shallow, sk, sc := chain(2, 0x10)
	alone := func(member hash.Hash, name string) hash.Hash {
		return f.quorum(types.QuorumData{Signers: []hash.Hash{member}, Threshold: 1,
			SignerResolution: types.SignerResolutionIdentityResolved, Name: name})
	}
	if got := f.verify(f.groupStatement(alone(shallow, "shallow"), 0x0e, keyed{sk, sc})); !got.Valid {
		t.Fatalf("control: a shallow member's controller → %+v, want valid", got)
	}

	deep, dk, dc := chain(quorumMaxDepth(), 0x40)
	b, bk, bc := f.controlled(0x90, 0x91)
	pair := f.quorum(types.QuorumData{Signers: []hash.Hash{deep, b}, Threshold: 1,
		SignerResolution: types.SignerResolutionIdentityResolved, Name: "pair"})
	if got := f.verify(f.groupStatement(pair, 0x92, keyed{bk, bc})); !got.Valid {
		t.Fatalf("B's statement as [A, B]'s → %+v, want valid", got)
	}
	if got := f.verify(f.groupStatement(alone(deep, "deep"), 0x93, keyed{dk, dc})); got.Valid {
		t.Fatalf("a statement as [A]'s, A too deep → %+v, want not valid", got)
	}
}

func quorumMaxDepth() int { return quorum.MaxResolverDepth }

// An identity-resolved member's controller is a cert verified as the
// identity's statement. One unsigned controller cert naming any key made it
// the member's controller in every group the member belongs to: IDENTITY
// §3.6's walk filters on liveness alone, which does not verify a statement's
// own signature. Live at go through 77b2ab3. Control: the same cert signed by
// the identity's quorum resolves. Red with the resolver's verification
// removed.
func TestCompanionD11_AnUnsignedControllerCertControlsNothing(t *testing.T) {
	f := newD10(t)
	mk, mID := f.key(0x31)
	member := f.quorum(types.QuorumData{Signers: []hash.Hash{mID.ContentHash}, Threshold: 1})
	_, x := f.key(0x32)
	cert := f.put(makeIdentityCert(member, x.ContentHash, types.FunctionController, types.ModePublic))
	group := f.quorum(types.QuorumData{Signers: []hash.Hash{member}, Threshold: 1,
		SignerResolution: types.SignerResolutionIdentityResolved})
	if ss, _, err := f.q.CurrentSignerSet(group); err != nil || len(ss) != 0 {
		t.Fatalf("an unsigned controller cert → group set %v, %v; want empty", ss, err)
	}
	f.sign(mk, mID, cert)
	if ss, _, err := f.q.CurrentSignerSet(group); err != nil || len(ss) != 1 || ss[0] != x.ContentHash {
		t.Fatalf("control: signed by the member's quorum → %v, %v; want [X]", ss, err)
	}
}

// The binding checker counts a grantee's cert only if it verifies as its
// attesting party's statement. One unsigned cert re-bound a grantee whose
// genuine agent cert its controller had revoked. Live at go through
// b064d0d. Control: the genuine cert, unrevoked, binds.
func TestBindingCheckerCountsOnlyVerifiedCerts(t *testing.T) {
	f := newD10(t)
	pc, _ := types.IdentityPeerConfigData{TrustsQuorum: f.quorum(types.QuorumData{Threshold: 1})}.ToEntity()
	f.cs.Put(pc)
	bindConfiguredPeerConfig(t, f.cs, f.li, unwiredPeer, pc)
	ck, ctrl := f.key(0x41)
	_, grantee := f.key(0x42)
	b := NewBindingChecker(f.cs, f.li, f.att, PolicyAllowAnyAttestedAgent)
	genuine := f.put(makeIdentityCert(ctrl.ContentHash, grantee.ContentHash, types.FunctionAgent, types.ModePublic))
	f.sign(ck, ctrl, genuine)
	if err := b.CheckGranteeBinding(grantee.ContentHash, entity.Envelope{}); err != nil {
		t.Fatalf("control: the genuine cert → %v, want bound", err)
	}
	rev := f.put(revocationOf(ctrl.ContentHash, genuine))
	f.sign(ck, ctrl, rev)
	f.put(makeIdentityCert(ctrl.ContentHash, grantee.ContentHash, types.FunctionAgent, types.ModeInternal))
	if err := b.CheckGranteeBinding(grantee.ContentHash, entity.Envelope{}); err == nil {
		t.Fatal("one unsigned cert re-bound a grantee whose agent cert was revoked")
	}
}
