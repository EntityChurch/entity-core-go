package quorum

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/attestation"
)

// Companion DRAFT 12 item 34 on go's sync path, in bind order: one tree:merge
// can bind a quorum together with its first update, and handleMerge binds in
// map order, which Go randomizes. When the update binds first, the keeper must
// still select the quorum's set: the same write binds it, it is just not bound
// yet (companion DRAFT 13 item 42). Selection only — keep verifies every
// signature, and readers still judge over bound state.
//
// Red before 2026-11-03: entitledSigners asked IsQuorumID, which reads the
// binding, found none, fell back to [quorum_id], and kept nothing a reader
// counts; the synced update never took effect. Rust's -11-02-b §4 named the
// shape at its own seat and flagged go's KeepBeforeBind as unmeasured.
func TestQuorumSyncKeepsWhenTheUpdateBindsBeforeItsQuorum(t *testing.T) {
	for _, hook := range []string{"pre-bind", "sync"} {
		for _, quorumFirst := range []bool{true, false} {
			moved, kept := runQuorumSyncOrder(t, hook, quorumFirst, true)
			if !kept || !moved {
				t.Errorf("%s, quorum bound first=%v: kept=%v set moved=%v, want both", hook, quorumFirst, kept, moved)
			}
		}
	}
}

// Item 42's control, for the quorum: carried and not bound by the merge, so
// nothing is selected from it. Red at 46467aa.
func TestQuorumSyncKeepsNothingForAQuorumCarriedAndNotBound(t *testing.T) {
	for _, hook := range []string{"pre-bind", "sync"} {
		if _, kept := runQuorumSyncOrder(t, hook, false, false); kept {
			t.Errorf("%s: kept a signature selected from a quorum the write carried and did not bind", hook)
		}
	}
}

func runQuorumSyncOrder(t *testing.T, hook string, quorumFirst, mergeBindsQuorum bool) (moved, kept bool) {
	t.Helper()
	cs := store.NewMemoryContentStore()
	li := store.NewNotifyingLocationIndex(store.NewMemoryLocationIndex(), make(chan store.TreeChangeEvent, 64), nil)
	att := attestation.NewHandler()
	att.SetupStore(cs, li, "")
	q := NewHandler()
	q.SetupStore(cs, li, "")
	q.SetupAttestation(att)
	if hook == "pre-bind" {
		li.AddPreBindHook("quorum/keep-before-bind", q.KeepBeforeBind)
	} else {
		li.AddNamedSyncHook("quorum/cache-invalidator", q.OnTreeChange)
	}
	local, _ := crypto.Generate()

	a, next := newSigner(t, 0xe1), newSigner(t, 0xe2)
	cs.Put(a.idEnt)
	cs.Put(next.idEnt)

	// What the merge carried, all of it in the content store before any bind.
	qEnt, _ := types.QuorumData{Signers: []hash.Hash{a.idHash}, Threshold: 1, Name: "order"}.ToEntity()
	cs.Put(qEnt)
	group := qEnt.ContentHash
	props, _ := types.EncodeProperties(types.QuorumUpdateProperties{Kind: types.KindQuorumUpdate,
		NewSigners: []hash.Hash{next.idHash}, NewThreshold: 1})
	ad := types.AttestationData{Attesting: group, Attested: group, Properties: props}
	uEnt, _ := ad.ToEntity()
	cs.Put(uEnt)
	att.Index().Add(uEnt.ContentHash, ad)
	u := uEnt.ContentHash

	sig, _ := types.SignatureData{Target: u, Signer: a.idHash, Signature: a.kp.Sign(u.Bytes())}.ToEntity()
	sigPath := types.InvariantSignaturePath(string(a.kp.PeerID()), u)
	hctx := &handler.HandlerContext{Origin: handler.OriginPeer, Store: cs, LocationIndex: li, LocalPeerID: local.PeerID(),
		CarriedSignatures: map[hash.Hash][]handler.CarriedSignature{u: {{
			Path: sigPath, Signature: sig, Signer: a.idEnt}}}}
	hctx.WriteBinds = map[hash.Hash]struct{}{u: {}}
	if mergeBindsQuorum {
		hctx.WriteBinds[group] = struct{}{}
	}

	bindQuorum := func() {
		if !mergeBindsQuorum {
			return
		}
		if _, err := hctx.TreeSet(QuorumPath(group), group, "merge"); err != nil {
			t.Fatal(err)
		}
	}
	if quorumFirst {
		bindQuorum()
	}
	if _, err := hctx.TreeSet(QuorumEventPath(group, u), u, "merge"); err != nil {
		t.Fatal(err)
	}
	if !quorumFirst {
		bindQuorum()
	}

	got, ok := li.Get(sigPath)
	kept = ok && got == sig.ContentHash
	signers, _, err := q.CurrentSignerSet(group)
	moved = err == nil && len(signers) == 1 && signers[0] == next.idHash
	return moved, kept
}

// Item 42's other half: an update merged with its predecessor. The keeper
// selects the predecessor's set when the same write binds the predecessor,
// and nothing when the write only carries it. Carried and not bound, the
// predecessor is under no authority here: its new_signers are whatever the
// caller wrote, so selecting from them would let the caller choose whose
// signatures over the successor are kept. Red at 46467aa, which read the
// predecessor from the content store.
func TestQuorumSyncSelectsFromAPredecessorOnlyWhenTheWriteBindsIt(t *testing.T) {
	for _, hook := range []string{"pre-bind", "sync"} {
		if !runPredecessorSync(t, hook, true) {
			t.Errorf("%s: predecessor bound by the same merge: the successor's signature was not kept", hook)
		}
		if runPredecessorSync(t, hook, false) {
			t.Errorf("%s: predecessor carried and not bound: kept a signature by the set it names", hook)
		}
	}
}

func runPredecessorSync(t *testing.T, hook string, mergeBindsPredecessor bool) bool {
	t.Helper()
	cs := store.NewMemoryContentStore()
	li := store.NewNotifyingLocationIndex(store.NewMemoryLocationIndex(), make(chan store.TreeChangeEvent, 64), nil)
	att := attestation.NewHandler()
	att.SetupStore(cs, li, "")
	li.AddNamedSyncHook("attestation/index", att.OnTreeChange)
	q := NewHandler()
	q.SetupStore(cs, li, "")
	q.SetupAttestation(att)
	if hook == "pre-bind" {
		li.AddPreBindHook("quorum/keep-before-bind", q.KeepBeforeBind)
	} else {
		li.AddNamedSyncHook("quorum/cache-invalidator", q.OnTreeChange)
	}
	local, _ := crypto.Generate()
	a, x, y := newSigner(t, 0xe5), newSigner(t, 0xe6), newSigner(t, 0xe7)
	for _, s := range []signer{a, x, y} {
		cs.Put(s.idEnt)
	}
	qEnt, _ := types.QuorumData{Signers: []hash.Hash{a.idHash}, Threshold: 1, Name: "pred"}.ToEntity()
	cs.Put(qEnt)
	group := qEnt.ContentHash
	if err := li.Set(QuorumPath(group), group); err != nil {
		t.Fatal(err)
	}

	update := func(to signer, supersedes *hash.Hash) hash.Hash {
		props, _ := types.EncodeProperties(types.QuorumUpdateProperties{Kind: types.KindQuorumUpdate,
			NewSigners: []hash.Hash{to.idHash}, NewThreshold: 1})
		ent, _ := types.AttestationData{Attesting: group, Attested: group, Properties: props, Supersedes: supersedes}.ToEntity()
		cs.Put(ent)
		return ent.ContentHash
	}
	u1 := update(x, nil) // carried; bound only when the merge binds it
	u2 := update(y, &u1) // signed by X, the set U1 names

	sig, _ := types.SignatureData{Target: u2, Signer: x.idHash, Signature: x.kp.Sign(u2.Bytes())}.ToEntity()
	sigPath := types.InvariantSignaturePath(string(x.kp.PeerID()), u2)
	hctx := &handler.HandlerContext{Origin: handler.OriginPeer, Store: cs, LocationIndex: li, LocalPeerID: local.PeerID(),
		CarriedSignatures: map[hash.Hash][]handler.CarriedSignature{u2: {{
			Path: sigPath, Signature: sig, Signer: x.idEnt}}}}
	hctx.WriteBinds = map[hash.Hash]struct{}{u2: {}}
	if mergeBindsPredecessor {
		hctx.WriteBinds[u1] = struct{}{}
	}
	// The successor binds first: the order in which item 42 matters.
	if _, err := hctx.TreeSet(QuorumEventPath(group, u2), u2, "merge"); err != nil {
		t.Fatal(err)
	}
	if mergeBindsPredecessor {
		if _, err := hctx.TreeSet(QuorumEventPath(group, u1), u1, "merge"); err != nil {
			t.Fatal(err)
		}
	}
	got, ok := li.Get(sigPath)
	return ok && got == sig.ContentHash
}
