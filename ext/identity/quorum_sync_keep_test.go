package identity

import (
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

// Companion DRAFT 9 items 6 and 22 on QUORUM's sync path, identity-resolved:
// a synced quorum-update of G = [I] arrives carrying the signature of I's
// controller, which is what K-of-N counts for G under identity-resolved. The
// receiving side keeps it — by the RESOLVED set in effect, the one
// attestation's create keeps for (entitledSigners) — so the update takes
// effect with nothing carried afterwards: G's set resolves to J's controller. Control: carried by a key that is
// not I's controller → nothing kept, the set does not move.
//
// Red before 2026-11-02: both QUORUM hooks kept by signerSetForValidation,
// the unresolved member set, so they asked for I's own signature, found none
// carried, and kept nothing; the synced update never took effect. Found by an
// audit for py's double-resolution shape (py's -11-02-a §2), which go does
// not have; this is its mirror, a resolution missing rather than doubled.
func TestQuorumSyncKeepsByTheResolvedSet(t *testing.T) {
	for _, hook := range []string{"pre-bind", "sync"} {
		t.Run(hook, func(t *testing.T) {
			if moved, kept := runQuorumSyncKeep(t, hook, true); !kept || !moved {
				t.Fatalf("carried by I's controller: kept=%v set moved=%v, want both", kept, moved)
			}
			if moved, kept := runQuorumSyncKeep(t, hook, false); kept || moved {
				t.Fatalf("control, carried by a stranger: kept=%v set moved=%v, want neither", kept, moved)
			}
		})
	}
}

func runQuorumSyncKeep(t *testing.T, hook string, byController bool) (moved, kept bool) {
	t.Helper()
	cs := store.NewMemoryContentStore()
	li := store.NewNotifyingLocationIndex(store.NewMemoryLocationIndex(), make(chan store.TreeChangeEvent, 64), nil)
	att := attestation.NewHandler()
	att.SetupStore(cs, li, "")
	q := quorum.NewHandler()
	q.SetupStore(cs, li, "")
	q.SetupAttestation(att)
	local, _ := crypto.Generate()
	h := NewHandler()
	h.SetupStore(cs, li, local.PeerID())
	if err := h.SetupSubstrate(att, q); err != nil {
		t.Fatal(err)
	}
	if hook == "pre-bind" {
		li.AddPreBindHook("quorum/keep-before-bind", q.KeepBeforeBind)
	} else {
		li.AddNamedSyncHook("quorum/cache-invalidator", q.OnTreeChange)
	}

	key := func(b byte) (crypto.Keypair, entity.Entity) {
		var seed [32]byte
		seed[0] = b
		kp := crypto.FromSeed(seed)
		id, _ := kp.IdentityEntity()
		cs.Put(id)
		return kp, id
	}
	sign := func(kp crypto.Keypair, id entity.Entity, target hash.Hash) entity.Entity {
		sig, _ := types.SignatureData{Target: target, Signer: id.ContentHash, Signature: kp.Sign(target.Bytes())}.ToEntity()
		return sig
	}
	putQuorum := func(d types.QuorumData) hash.Hash {
		ent, _ := d.ToEntity()
		cs.Put(ent)
		_ = li.Set(quorum.QuorumPath(ent.ContentHash), ent.ContentHash)
		return ent.ContentHash
	}
	putAtt := func(a types.AttestationData) hash.Hash {
		ent, _ := a.ToEntity()
		cs.Put(ent)
		att.Index().Add(ent.ContentHash, a)
		return ent.ContentHash
	}

	// I: a concrete 1-of-1 identity over k, controlled by ctrl.
	k, kID := key(0xd1)
	member := putQuorum(types.QuorumData{Signers: []hash.Hash{kID.ContentHash}, Threshold: 1})
	ctrlKey, ctrl := key(0xd2)
	cert := putAtt(makeIdentityCert(member, ctrl.ContentHash, types.FunctionController, types.ModePublic))
	certSig := sign(k, kID, cert)
	cs.Put(certSig)
	_ = li.Set(types.InvariantSignaturePath(string(k.PeerID()), cert), certSig.ContentHash)

	group := putQuorum(types.QuorumData{Signers: []hash.Hash{member}, Threshold: 1,
		SignerResolution: types.SignerResolutionIdentityResolved, Name: "g"})
	// J: a second identity, controlled by nextCtrl. Under identity-resolved
	// the set the update installs resolves to J's controller.
	j, jID := key(0xd5)
	nextMember := putQuorum(types.QuorumData{Signers: []hash.Hash{jID.ContentHash}, Threshold: 1, Name: "j"})
	_, next := key(0xd3)
	jCert := putAtt(makeIdentityCert(nextMember, next.ContentHash, types.FunctionController, types.ModePublic))
	jSig := sign(j, jID, jCert)
	cs.Put(jSig)
	_ = li.Set(types.InvariantSignaturePath(string(j.PeerID()), jCert), jSig.ContentHash)
	props, _ := types.EncodeProperties(types.QuorumUpdateProperties{Kind: types.KindQuorumUpdate,
		NewSigners: []hash.Hash{nextMember}, NewThreshold: 1})
	u := putAtt(types.AttestationData{Attesting: group, Attested: group, Properties: props})

	sk, sID := ctrlKey, ctrl
	if !byController {
		sk, sID = key(0xd4)
	}
	sig := sign(sk, sID, u)
	sigPath := types.InvariantSignaturePath(string(sk.PeerID()), u)
	hctx := &handler.HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: local.PeerID(),
		CarriedSignatures: map[hash.Hash][]handler.CarriedSignature{u: {{
			Path: sigPath, Signature: sig, Signer: sID}}}}
	if _, err := hctx.TreeSet(quorum.QuorumEventPath(group, u), u, "merge"); err != nil {
		t.Fatal(err)
	}

	got, ok := li.Get(sigPath)
	kept = ok && got == sig.ContentHash
	signers, _, err := q.CurrentSignerSet(group)
	moved = err == nil && len(signers) == 1 && signers[0] == next.ContentHash
	return moved, kept
}
