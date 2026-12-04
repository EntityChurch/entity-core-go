package identity

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/attestation"
	"go.entitychurch.org/entity-core-go/ext/quorum"
)

// Companion DRAFT 12 item 34, IDENTITY's half of the bind-order row
// (quorum's is TestQuorumSyncKeepsWhenTheUpdateBindsBeforeItsQuorum): one
// tree:merge binds an identity quorum with a cert it attests, in map order.
// When the cert binds first, its keeper must still select the quorum's
// members: the same write binds the quorum, it is just not bound yet
// (companion DRAFT 13 item 42).
//
// Red before 2026-11-03: the keeper reached QUORUM's entitledSigners, which
// read only bound state, and kept nothing.
func TestIdentitySyncKeepsWhenTheCertBindsBeforeItsQuorum(t *testing.T) {
	for _, hook := range []string{"pre-bind", "sync"} {
		for _, quorumFirst := range []bool{true, false} {
			if !runIdentitySyncOrder(t, hook, quorumFirst, true) {
				t.Errorf("%s, quorum bound first=%v: the member's carried signature was not kept", hook, quorumFirst)
			}
		}
	}
}

// Item 42's control: binds, not carries. The merge carries the quorum and
// does not bind it, so the quorum is under no authority at this peer and the
// keeper selects nothing from it. Red at 46467aa, which selected from any
// quorum in the content store.
func TestIdentitySyncKeepsNothingForAQuorumCarriedAndNotBound(t *testing.T) {
	for _, hook := range []string{"pre-bind", "sync"} {
		if runIdentitySyncOrder(t, hook, false, false) {
			t.Errorf("%s: kept a signature selected from a quorum the write carried and did not bind", hook)
		}
	}
}

func runIdentitySyncOrder(t *testing.T, hook string, quorumFirst, mergeBindsQuorum bool) bool {
	t.Helper()
	var seed [32]byte
	seed[0] = 0x91
	member := crypto.FromSeed(seed)
	memberID, _ := member.IdentityEntity()
	seed[0] = 0x92
	ctrlID, _ := crypto.FromSeed(seed).IdentityEntity()
	local, _ := crypto.Generate()

	cs := store.NewMemoryContentStore()
	li := store.NewNotifyingLocationIndex(store.NewMemoryLocationIndex(), make(chan store.TreeChangeEvent, 64), nil)
	att := attestation.NewHandler()
	att.SetupStore(cs, li, "")
	q := quorum.NewHandler()
	q.SetupStore(cs, li, "")
	q.SetupAttestation(att)
	h := NewHandler()
	h.SetupStore(cs, li, local.PeerID())
	if err := h.SetupSubstrate(att, q); err != nil {
		t.Fatal(err)
	}
	if hook == "pre-bind" {
		li.AddPreBindHook("identity/keep-before-bind", h.KeepBeforeBind)
	} else {
		li.AddNamedSyncHook("identity/process-attestation", h.OnTreeChange)
	}

	// What the merge carried, all of it in the content store before any bind.
	cs.Put(memberID)
	cs.Put(ctrlID)
	qEnt, _ := types.QuorumData{Signers: []hash.Hash{memberID.ContentHash}, Threshold: 1}.ToEntity()
	cs.Put(qEnt)
	cert := makeIdentityCert(qEnt.ContentHash, ctrlID.ContentHash, types.FunctionController, types.ModePublic)
	certEnt, _ := cert.ToEntity()
	cs.Put(certEnt)
	att.Index().Add(certEnt.ContentHash, cert)
	sig, _ := types.SignatureData{Target: certEnt.ContentHash, Signer: memberID.ContentHash,
		Signature: member.Sign(certEnt.ContentHash.Bytes())}.ToEntity()
	sigPath := types.InvariantSignaturePath(string(member.PeerID()), certEnt.ContentHash)

	hctx := &handler.HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: local.PeerID(),
		CarriedSignatures: map[hash.Hash][]handler.CarriedSignature{certEnt.ContentHash: {{
			Path: sigPath, Signature: sig, Signer: memberID}}}}
	hctx.WriteBinds = map[hash.Hash]struct{}{certEnt.ContentHash: {}}
	if mergeBindsQuorum {
		hctx.WriteBinds[qEnt.ContentHash] = struct{}{}
	}
	bindQuorum := func() {
		if !mergeBindsQuorum {
			return
		}
		if _, err := hctx.TreeSet(quorum.QuorumPath(qEnt.ContentHash), qEnt.ContentHash, "merge"); err != nil {
			t.Fatal(err)
		}
	}
	if quorumFirst {
		bindQuorum()
	}
	if _, err := hctx.TreeSet(PublicCertPath(certEnt.ContentHash), certEnt.ContentHash, "merge"); err != nil {
		t.Fatal(err)
	}
	if !quorumFirst {
		bindQuorum()
	}
	got, ok := li.Get(sigPath)
	return ok && got == sig.ContentHash
}
