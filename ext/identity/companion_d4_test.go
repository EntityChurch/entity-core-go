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

// Companion DRAFT 4 §4, "a synced statement arrives with its signature"
// (item 22): an identity cert bound by a request that carries its entitled
// signer's signature is kept by the receiving side — identity's sync hook
// keeps the signature through keep before judging the cert, so the cert
// stays bound and verifies afterwards with nothing carried. Control: the same
// cert bound with no signature carried is unbound (fail-closed).
//
// The "put" arm: a remote tree:put is an arrival (repair set §7.3), and it
// keeps its carried entitled signatures as a merge does — ruled keep (arch
// ROUTING-2026-11-06-a §3; rust A-R38-3, py SA-PY-118). The gate row is
// validate's identity_d17_a_put_keeps_its_carried_entitled_signatures.
func TestCompanionD4_SyncedCertKeepsItsSignature(t *testing.T) {
	for _, op := range []string{"merge", "put"} {
		t.Run(op, func(t *testing.T) { companionD4SyncedCertKeepsItsSignature(t, op) })
	}
}

func companionD4SyncedCertKeepsItsSignature(t *testing.T, op string) {
	var seed [32]byte
	seed[0] = 0x71
	member := crypto.FromSeed(seed)
	memberID, _ := member.IdentityEntity()
	var seed2 [32]byte
	seed2[0] = 0x72
	ctrlID, _ := crypto.FromSeed(seed2).IdentityEntity()
	local, _ := crypto.Generate()

	run := func(t *testing.T, carry bool) (bound bool, verifies bool) {
		cs := store.NewMemoryContentStore()
		events := make(chan store.TreeChangeEvent, 64)
		li := store.NewNotifyingLocationIndex(store.NewMemoryLocationIndex(), events, nil)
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
		installOwnGrantUnwired(t, cs, li)
		li.AddNamedSyncHook("identity/process-attestation", h.OnTreeChange)

		cs.Put(memberID)
		qEnt, _ := types.QuorumData{Signers: []hash.Hash{memberID.ContentHash}, Threshold: 1}.ToEntity()
		cs.Put(qEnt)
		_ = li.Set(quorum.QuorumPath(qEnt.ContentHash), qEnt.ContentHash)
		cs.Put(ctrlID)

		cert := makeIdentityCert(qEnt.ContentHash, ctrlID.ContentHash, types.FunctionController, types.ModePublic)
		certEnt, _ := cert.ToEntity()
		cs.Put(certEnt)
		att.Index().Add(certEnt.ContentHash, cert)
		sig, _ := types.SignatureData{Target: certEnt.ContentHash, Signer: memberID.ContentHash,
			Signature: member.Sign(certEnt.ContentHash.Bytes())}.ToEntity()

		hctx := &handler.HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: local.PeerID()}
		if carry {
			hctx.CarriedSignatures = map[hash.Hash][]handler.CarriedSignature{certEnt.ContentHash: {{
				Path:      types.InvariantSignaturePath(string(member.PeerID()), certEnt.ContentHash),
				Signature: sig, Signer: memberID}}}
		}
		path := PublicCertPath(certEnt.ContentHash)
		if _, err := hctx.TreeSet(path, certEnt.ContentHash, op); err != nil {
			t.Fatal(err)
		}
		_, bound = li.Get(path)
		return bound, IdentityVerifyCert(cs, li, hctx.LocalPeerID, att.Index(), q, certEnt.ContentHash, cert) == nil
	}

	if bound, ok := run(t, true); !bound || !ok {
		t.Fatalf("carried with the sync: bound=%v verifies=%v, want both — the receiving side keeps the signature", bound, ok)
	}
	if bound, ok := run(t, false); bound || ok {
		t.Fatalf("control, nothing carried: bound=%v verifies=%v, want neither", bound, ok)
	}
}

// Companion DRAFT 9 items 6 and 22, §4 "reachable after it verifies", at the
// receiving side: a synced cert is not reachable before its signature is
// kept. A reader that sees the cert's binding the moment it commits — before
// any sync hook runs — finds the entitled signer's signature already at its
// pointer, because identity keeps it in the pre-bind hook (retain, keep, bind,
// release), and the retention that held the cert until its binding has ended.
// With only the post-commit keep, that reader finds the pointer empty.
//
// Companion DRAFT 10 §4 satisfaction mode (GUIDE-CONFORMANCE §5.2b.1, no knob
// exists): in-process, not a wire row. Mutation, executed 2026-11-01: the
// pre-bind hook unwired (bound, then kept) → red, 1 read and 0 found.
func TestCompanionD9_SyncedCertIsNotReachableBeforeItVerifies(t *testing.T) {
	var seed [32]byte
	seed[0] = 0x81
	member := crypto.FromSeed(seed)
	memberID, _ := member.IdentityEntity()
	var seed2 [32]byte
	seed2[0] = 0x82
	ctrlID, _ := crypto.FromSeed(seed2).IdentityEntity()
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
	installOwnGrantUnwired(t, cs, li)
	li.AddPreBindHook("identity/keep-before-bind", h.KeepBeforeBind)
	li.AddNamedSyncHook("identity/process-attestation", h.OnTreeChange)

	cs.Put(memberID)
	qEnt, _ := types.QuorumData{Signers: []hash.Hash{memberID.ContentHash}, Threshold: 1}.ToEntity()
	cs.Put(qEnt)
	_ = li.Set(quorum.QuorumPath(qEnt.ContentHash), qEnt.ContentHash)
	cs.Put(ctrlID)
	cert := makeIdentityCert(qEnt.ContentHash, ctrlID.ContentHash, types.FunctionController, types.ModePublic)
	certEnt, _ := cert.ToEntity()
	cs.Put(certEnt)
	att.Index().Add(certEnt.ContentHash, cert)
	sig, _ := types.SignatureData{Target: certEnt.ContentHash, Signer: memberID.ContentHash,
		Signature: member.Sign(certEnt.ContentHash.Bytes())}.ToEntity()
	sigPath := types.InvariantSignaturePath(string(member.PeerID()), certEnt.ContentHash)
	path := PublicCertPath(certEnt.ContentHash)

	var reads, found int
	li.AddCommitObserver(func(evt store.TreeChangeEvent) {
		if evt.Path != path || evt.Hash != certEnt.ContentHash {
			return
		}
		reads++
		if h, ok := li.Get(sigPath); ok && h == sig.ContentHash {
			found++
		}
	})

	hctx := &handler.HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: local.PeerID(),
		CarriedSignatures: map[hash.Hash][]handler.CarriedSignature{certEnt.ContentHash: {{
			Path: sigPath, Signature: sig, Signer: memberID}}}}
	if _, err := hctx.TreeSet(path, certEnt.ContentHash, "merge"); err != nil {
		t.Fatal(err)
	}
	if reads != 1 || found != 1 {
		t.Fatalf("a reader at the cert's binding: %d reads, %d found its signature; want the signature kept before the binding", reads, found)
	}
	if _, ok := li.Get(path); !ok {
		t.Fatal("the cert verifies and must stay bound")
	}
	if noStoreErr(store.Retained(cs, certEnt.ContentHash)) {
		t.Fatal("the retention that held the cert until its binding did not end")
	}
}

// noStoreErr unwraps a (bool, error) store answer in a test; a store error
// fails loudly (these tests run on stores that do not fail).
func noStoreErr(b bool, err error) bool {
	if err != nil {
		panic(err)
	}
	return b
}
