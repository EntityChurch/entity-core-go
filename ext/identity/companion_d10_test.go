package identity

import (
	"context"
	"errors"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/attestation"
	"go.entitychurch.org/entity-core-go/ext/quorum"
)

// d10 is a peer's attestation graph with QUORUM registered into ATTESTATION
// and IDENTITY's resolver registered into QUORUM, as a running peer wires
// them.
type d10 struct {
	t   *testing.T
	cs  store.ContentStore
	li  store.LocationIndex
	att *attestation.Handler
	q   *quorum.Handler
}

func newD10(t *testing.T) *d10 {
	t.Helper()
	cs, li := store.NewMemoryContentStore(), store.NewMemoryLocationIndex()
	att := attestation.NewHandler()
	att.SetupStore(cs, li, "")
	q := quorum.NewHandler()
	q.SetupStore(cs, li, "")
	q.SetupAttestation(att)
	if err := q.RegisterResolver(types.SignerResolutionIdentityResolved, makeIdentityResolvedResolver(att, q, func() crypto.PeerID { return unwiredPeer })); err != nil {
		t.Fatal(err)
	}
	return &d10{t: t, cs: cs, li: li, att: att, q: q}
}

func (f *d10) key(b byte) (crypto.Keypair, entity.Entity) {
	var seed [32]byte
	seed[0] = b
	kp := crypto.FromSeed(seed)
	id, err := kp.IdentityEntity()
	if err != nil {
		f.t.Fatal(err)
	}
	f.cs.Put(id)
	return kp, id
}

func (f *d10) quorum(q types.QuorumData) hash.Hash {
	ent, err := q.ToEntity()
	if err != nil {
		f.t.Fatal(err)
	}
	f.cs.Put(ent)
	f.li.Set(quorum.QuorumPath(ent.ContentHash), ent.ContentHash)
	return ent.ContentHash
}

func (f *d10) put(a types.AttestationData) hash.Hash {
	ent, err := a.ToEntity()
	if err != nil {
		f.t.Fatal(err)
	}
	f.cs.Put(ent)
	f.att.Index().Add(ent.ContentHash, a)
	return ent.ContentHash
}

func (f *d10) sign(kp crypto.Keypair, id entity.Entity, target hash.Hash) {
	sig, err := types.SignatureData{Target: target, Signer: id.ContentHash, Signature: kp.Sign(target.Bytes())}.ToEntity()
	if err != nil {
		f.t.Fatal(err)
	}
	f.cs.Put(sig)
	f.li.Set(types.InvariantSignaturePath(string(kp.PeerID()), target), sig.ContentHash)
}

func revocationOf(attesting, target hash.Hash) types.AttestationData {
	props, _ := types.EncodeProperties(struct {
		Kind string `cbor:"kind"`
	}{Kind: types.KindRevocation})
	return types.AttestationData{Attesting: attesting, Attested: target, Properties: props}
}

// verify is attestation:verify with nothing passed.
func (f *d10) verify(h hash.Hash) types.AttestationVerifyResultData {
	f.t.Helper()
	params, err := types.AttestationVerifyRequestData{AttestationHash: h}.ToEntity()
	if err != nil {
		f.t.Fatal(err)
	}
	resp, err := f.att.Handle(context.Background(), &handler.Request{
		Operation: "verify",
		Params:    params,
		Context:   &handler.HandlerContext{Store: f.cs, LocationIndex: f.li},
	})
	if err != nil || resp.Status != 200 {
		f.t.Fatalf("attestation:verify → %v, %v", resp, err)
	}
	out, err := types.AttestationVerifyResultDataFromEntity(resp.Result)
	if err != nil {
		f.t.Fatal(err)
	}
	return out
}

// Companion DRAFT 10 §4, a quorum's statement verifies by default (item 26):
// attestation:verify, nothing passed, over an attestation whose attesting is
// a quorum of threshold K with K of its members' signatures → valid.
// Controls: K − 1 → not valid; no verifier registered for the party → not
// valid. Red with the single-sig default: the K row answers
// invalid_signature.
func TestCompanionD10_AQuorumsStatementVerifiesByDefault(t *testing.T) {
	f := newD10(t)
	k1, id1 := f.key(0xa1)
	k2, id2 := f.key(0xa2)
	_, id3 := f.key(0xa3)
	qID := f.quorum(types.QuorumData{Signers: []hash.Hash{id1.ContentHash, id2.ContentHash, id3.ContentHash}, Threshold: 2})
	_, subject := f.key(0xa4)

	full := f.put(makeIdentityCert(qID, subject.ContentHash, types.FunctionController, types.ModePublic))
	f.sign(k1, id1, full)
	f.sign(k2, id2, full)
	if got := f.verify(full); !got.Valid {
		t.Fatalf("K of K signatures, nothing passed → %+v, want valid", got)
	}

	short := f.put(makeIdentityCert(qID, subject.ContentHash, types.FunctionAgent, types.ModePublic))
	f.sign(k1, id1, short)
	if got := f.verify(short); got.Valid || got.Reason != "invalid_signature" {
		t.Fatalf("control: K − 1 signatures → %+v, want invalid_signature", got)
	}

	// The same graph with no verifier registered: a party that is not a
	// system/peer and that no verifier claims is not verified.
	bare := attestation.NewHandler()
	bare.SetupStore(f.cs, f.li, "")
	bare.Index().Add(full, mustAtt(t, f.cs, full))
	f.att = bare
	if got := f.verify(full); got.Valid {
		t.Fatalf("control: no verifier registered → %+v, want not valid", got)
	}
}

func mustAtt(t *testing.T, cs store.ContentStore, h hash.Hash) types.AttestationData {
	t.Helper()
	ent, ok := cs.Get(h)
	if !ok {
		t.Fatal("attestation not stored")
	}
	a, err := types.AttestationDataFromEntity(ent)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// Item 26's registry: a name registers once (verifier_already_registered),
// and a party two verifiers claim is not verified — the reader does not
// pick.
func TestCompanionD10_AttestingVerifierRegistry(t *testing.T) {
	f := newD10(t)
	err := f.att.Index().RegisterAttestingVerifier(quorum.AttestingVerifierName, attestation.AttestingVerifier{
		Claims: func(context.Context, store.ContentStore, store.LocationIndex, hash.Hash) bool { return true },
		Verify: func(context.Context, store.ContentStore, store.LocationIndex, attestation.AttestationRef, hash.Hash, uint64) bool {
			return true
		},
	})
	if !errors.Is(err, attestation.ErrVerifierAlreadyRegistered) {
		t.Fatalf("registering %q twice → %v, want verifier_already_registered", quorum.AttestingVerifierName, err)
	}

	k1, id1 := f.key(0xb1)
	qID := f.quorum(types.QuorumData{Signers: []hash.Hash{id1.ContentHash}, Threshold: 1})
	_, subject := f.key(0xb2)
	h := f.put(makeIdentityCert(qID, subject.ContentHash, types.FunctionController, types.ModePublic))
	f.sign(k1, id1, h)
	if got := f.verify(h); !got.Valid {
		t.Fatalf("one claimant → %+v, want valid", got)
	}
	if err := f.att.Index().RegisterAttestingVerifier("rival", attestation.AttestingVerifier{
		Claims: func(_ context.Context, cs store.ContentStore, li store.LocationIndex, p hash.Hash) bool {
			return quorum.IsQuorumID(cs, li, p)
		},
		Verify: func(context.Context, store.ContentStore, store.LocationIndex, attestation.AttestationRef, hash.Hash, uint64) bool {
			return true
		},
	}); err != nil {
		t.Fatal(err)
	}
	if got := f.verify(h); got.Valid {
		t.Fatalf("two claimants, both saying verified → %+v, want not valid", got)
	}
}

// Companion DRAFT 10 §4, a resolved signer set is not cached (item 27): a
// group quorum in identity-resolved mode; current_signer_set called once;
// member M's controller C1 then revoked by M's quorum → a signature by C1 no
// longer counts toward K. Control: a signature by M's live controller
// counts. Red with the resolved set cached: C1 still counts, because no
// §4.2.1 trigger sees a member's revocation.
func TestCompanionD10_AResolvedSignerSetIsNotCached(t *testing.T) {
	f := newD10(t)
	mk, mID := f.key(0xc1)
	member := f.quorum(types.QuorumData{Signers: []hash.Hash{mID.ContentHash}, Threshold: 1, Name: "M"})
	group := f.quorum(types.QuorumData{Signers: []hash.Hash{member}, Threshold: 1,
		SignerResolution: types.SignerResolutionIdentityResolved, Name: "G"})

	c1k, c1 := f.key(0xc2)
	cert1 := f.put(makeIdentityCert(member, c1.ContentHash, types.FunctionController, types.ModePublic))
	f.sign(mk, mID, cert1)
	signers, _, err := f.q.CurrentSignerSet(group)
	if err != nil || len(signers) != 1 || signers[0] != c1.ContentHash {
		t.Fatalf("G resolves to %v, %v; want [C1]", signers, err)
	}

	// M's quorum rotates: a second controller, and C1 revoked K-of-N.
	c2k, c2 := f.key(0xc3)
	cert2 := f.put(makeIdentityCert(member, c2.ContentHash, types.FunctionController, types.ModePublic))
	f.sign(mk, mID, cert2)
	rev := f.put(revocationOf(member, cert1))
	f.sign(mk, mID, rev)

	statement := func(by crypto.Keypair, byID entity.Entity, b byte) attestation.AttestationRef {
		_, subject := f.key(b)
		a := makeIdentityCert(group, subject.ContentHash, types.FunctionAgent, types.ModePublic)
		h := f.put(a)
		f.sign(by, byID, h)
		return attestation.AttestationRef{Hash: h, Data: a}
	}
	if ref := statement(c1k, c1, 0xc4); attestation.VerifiedAs(f.cs, f.li, f.att.Index(), ref, group) {
		t.Fatal("a signature by C1, revoked by M's quorum, still counts toward G's K")
	}
	if ref := statement(c2k, c2, 0xc5); !attestation.VerifiedAs(f.cs, f.li, f.att.Index(), ref, group) {
		t.Fatal("control: a signature by M's live controller C2 does not count")
	}
}

// A statement whose verification needs the signer set it is an input to
// terminates, and is not verified. Unsigned junk naming `supersedes:` the
// quorum's own update, attesting the quorum, made current_signer_set judge
// it against current_signer_set — a peer's stack overflowed on the first
// cache miss (go's verifier had the item 26 shape since DRAFT 3). Red, as a
// fatal stack overflow of the test binary, with the reader's context dropped
// at the verifier hop.
func TestCompanionD10_AStatementThatNeedsItsOwnSignerSetTerminates(t *testing.T) {
	t.Run("concrete quorum, junk successor of its update", func(t *testing.T) {
		f := newD10(t)
		mk, mID := f.key(0xd1)
		qID := f.quorum(types.QuorumData{Signers: []hash.Hash{mID.ContentHash}, Threshold: 1})
		_, next := f.key(0xd2)
		props, _ := types.EncodeProperties(types.QuorumUpdateProperties{Kind: types.KindQuorumUpdate,
			NewSigners: []hash.Hash{next.ContentHash}, NewThreshold: 1})
		u := f.put(types.AttestationData{Attesting: qID, Attested: qID, Properties: props})
		f.sign(mk, mID, u)
		junk := makeIdentityCert(qID, mID.ContentHash, types.FunctionController, types.ModePublic)
		junk.Supersedes = &u
		f.put(junk)
		signers, _, err := f.q.CurrentSignerSet(qID)
		if err != nil || len(signers) != 1 || signers[0] != next.ContentHash {
			t.Fatalf("→ %v, %v; want the update's set, the junk counting for nothing", signers, err)
		}
	})
	t.Run("identity-resolved group, junk successor of a member's controller cert", func(t *testing.T) {
		f := newD10(t)
		mk, mID := f.key(0xd3)
		member := f.quorum(types.QuorumData{Signers: []hash.Hash{mID.ContentHash}, Threshold: 1})
		group := f.quorum(types.QuorumData{Signers: []hash.Hash{member}, Threshold: 1,
			SignerResolution: types.SignerResolutionIdentityResolved})
		_, ctrl := f.key(0xd4)
		cert := f.put(makeIdentityCert(member, ctrl.ContentHash, types.FunctionController, types.ModePublic))
		f.sign(mk, mID, cert)
		junk := makeIdentityCert(group, ctrl.ContentHash, types.FunctionController, types.ModePublic)
		junk.Supersedes = &cert
		f.put(junk)
		signers, _, err := f.q.CurrentSignerSet(group)
		if err != nil || len(signers) != 1 || signers[0] != ctrl.ContentHash {
			t.Fatalf("→ %v, %v; want [ctrl], the junk counting for nothing", signers, err)
		}
	})
}

// Companion DRAFT 10 item 28: configure with no live controller is not an
// error — 200, caps: [] (not nil), and peer_config persisted. Red with the
// 404 no_live_controller go answered before.
func TestCompanionD10_ConfigureWithNoLiveControllerIs200(t *testing.T) {
	f := newD10(t)
	_, mID := f.key(0xe1)
	qID := f.quorum(types.QuorumData{Signers: []hash.Hash{mID.ContentHash}, Threshold: 1})
	kp, local := f.key(0xe2)
	w := &startupWriter{cs: f.cs, li: f.li}
	res, err := runConfigure(context.Background(), f.cs, f.li, unwiredPeer, w, f.att, f.q, kp, local,
		types.IdentityConfigureRequestData{TrustsQuorum: qID}, nil)
	if err != nil {
		t.Fatalf("configure with no live controller → %v, want 200", err)
	}
	if res.LocalPeerToControllerCaps == nil || len(res.LocalPeerToControllerCaps) != 0 {
		t.Fatalf("caps = %#v, want an empty list", res.LocalPeerToControllerCaps)
	}
	if _, ok := f.li.Get(identityPeerConfigPath); !ok {
		t.Fatal("peer_config not persisted")
	}
}

// An unverified quorum-update changes nothing (companion DRAFT 3 item 15
// applied to QUORUM §4.2's walk; routed to arch with go's -11-01 packet).
// One unsigned quorum-update in the attestation index — which holds every
// attestation bound anywhere — replaced a quorum's signer set with any key,
// on the first cache miss: the walk trusted presence as validation. Control:
// the same update signed by the set before it takes effect. Red with the
// walk's verification removed.
func TestCompanionD10_AnUnverifiedQuorumUpdateChangesNothing(t *testing.T) {
	f := newD10(t)
	mk, mID := f.key(0x91)
	_, other := f.key(0x92)
	qID := f.quorum(types.QuorumData{Signers: []hash.Hash{mID.ContentHash}, Threshold: 1})
	props, _ := types.EncodeProperties(types.QuorumUpdateProperties{Kind: types.KindQuorumUpdate,
		NewSigners: []hash.Hash{other.ContentHash}, NewThreshold: 1})
	u := f.put(types.AttestationData{Attesting: qID, Attested: qID, Properties: props})
	signers, _, err := f.q.CurrentSignerSet(qID)
	if err != nil || len(signers) != 1 || signers[0] != mID.ContentHash {
		t.Fatalf("an unsigned quorum-update in the index → signer set %v, %v; want the quorum's own [M]", signers, err)
	}
	f.sign(mk, mID, u)
	signers, _, err = f.q.CurrentSignerSet(qID)
	if err != nil || len(signers) != 1 || signers[0] != other.ContentHash {
		t.Fatalf("control: the update signed by M → %v, %v; want its new set", signers, err)
	}
}
