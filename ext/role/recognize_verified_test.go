package role

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/attestation"
	"go.entitychurch.org/entity-core-go/ext/identity"
	"go.entitychurch.org/entity-core-go/ext/quorum"
)

// Recognize-on-attestation counts a cert only if it verifies as its
// attesting party's statement (ROLE §4.7: an agent cert "signed by an
// identity the local peer recognizes"). Two unsigned certs — a controller
// cert from the trusted quorum naming X, an agent cert from X naming P —
// recognized P, bypassing identity_required. Live at go through b064d0d.
// Controls: the controller cert signed by the quorum but the agent cert
// unsigned → not recognized; both signed → recognized. Red with the
// verification removed.
func TestRecognizeIdentityCertCountsOnlyVerifiedCerts(t *testing.T) {
	cs, li := store.NewMemoryContentStore(), store.NewMemoryLocationIndex()
	att := attestation.NewHandler()
	att.SetupStore(cs, li, "")
	qh := quorum.NewHandler()
	qh.SetupStore(cs, li, "")
	qh.SetupAttestation(att)
	key := func(b byte) (crypto.Keypair, entity.Entity) {
		var s [32]byte
		s[0] = b
		kp := crypto.FromSeed(s)
		id, _ := kp.IdentityEntity()
		cs.Put(id)
		return kp, id
	}
	sign := func(kp crypto.Keypair, id entity.Entity, target hash.Hash) {
		sig, _ := types.SignatureData{Target: target, Signer: id.ContentHash, Signature: kp.Sign(target.Bytes())}.ToEntity()
		cs.Put(sig)
		li.Set(types.InvariantSignaturePath(string(kp.PeerID()), target), sig.ContentHash)
	}
	put := func(a types.AttestationData) hash.Hash {
		e, _ := a.ToEntity()
		cs.Put(e)
		att.Index().Add(e.ContentHash, a)
		return e.ContentHash
	}
	cert := func(attesting, attested hash.Hash, fn string) types.AttestationData {
		props, _ := types.EncodeProperties(types.IdentityCertProperties{Kind: types.KindIdentityCert, Function: fn, Mode: types.ModePublic})
		return types.AttestationData{Attesting: attesting, Attested: attested, Properties: props}
	}
	mk, mID := key(1)
	qe, _ := types.QuorumData{Signers: []hash.Hash{mID.ContentHash}, Threshold: 1}.ToEntity()
	cs.Put(qe)
	li.Set(quorum.QuorumPath(qe.ContentHash), qe.ContentHash)
	pc, _ := types.IdentityPeerConfigData{TrustsQuorum: qe.ContentHash}.ToEntity()
	cs.Put(pc)
	// Bound as configure binds it, with its proof (binding-admits §22.2): a
	// peer_config planted by li.Set alone confers no anchor.
	var self crypto.PeerID
	pcGen, err := (&handler.HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: self}).
		BeginBoundRetention(identity.PeerConfigPath, capability.PeerConfigAuthority(pc.ContentHash))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Retain(cs, pc.ContentHash, pcGen.Effect()); err != nil {
		t.Fatal(err)
	}
	li.Set(identity.PeerConfigPath, pc.ContentHash)
	if err := pcGen.Bound(); err != nil {
		t.Fatal(err)
	}
	xk, x := key(2)
	_, p := key(3)

	ctrl := put(cert(qe.ContentHash, x.ContentHash, types.FunctionController))
	agent := put(cert(x.ContentHash, p.ContentHash, types.FunctionAgent))
	if ok, _ := RecognizeIdentityCert(cs, li, self, att.Index(), qh, p.ContentHash); ok {
		t.Fatal("two unsigned certs recognized P")
	}
	sign(mk, mID, ctrl)
	if ok, _ := RecognizeIdentityCert(cs, li, self, att.Index(), qh, p.ContentHash); ok {
		t.Fatal("control: an unsigned agent cert under a signed controller recognized P")
	}
	sign(xk, x, agent)
	if ok, _ := RecognizeIdentityCert(cs, li, self, att.Index(), qh, p.ContentHash); !ok {
		t.Fatal("control: both certs signed, P not recognized")
	}
}
