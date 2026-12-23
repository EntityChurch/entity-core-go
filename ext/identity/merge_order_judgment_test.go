package identity

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/attestation"
	"go.entitychurch.org/entity-core-go/ext/quorum"
)

// One tree:merge binds a statement AND what its verdict depends on, in map
// order. The identity sync hook judged each binding as it landed, fail-closed,
// and never revisited an unbinding: a correct statement that happened to bind
// before its quorum, or before the publish that seeds its anchor, was refused
// at the contact. Red at go 1b8eb77 in both cases, recovery/cert first only;
// the D17 two-peer rows could not see it because they send every statement in
// a merge of its own. rust and py judge once after the merge's last binding
// (rust ROUTING-2026-11-05-a-...-a-foreign-quorum-s-controller-was-minted-a-cap
// §3.1; py's SA-PY-114); so does go now, through the merge's WriteScope.
//
// The fixtures are bound with the hook not yet wired; only the bindings under
// test go through hctx.TreeSet, in a chosen order, with WriteBinds and the
// WriteScope set as handleMerge sets them (TestMergeFinishesItsScopeAfterIts-
// LastBinding pins that handleMerge does). Mutations, each red: judge as the
// binding lands (ignore the scope); judge statements before seeding publishes.

func newHookedContactSeat(t *testing.T) (*contactSeat, *store.NotifyingLocationIndex) {
	t.Helper()
	cs := store.NewMemoryContentStore()
	li := store.NewNotifyingLocationIndex(store.NewMemoryLocationIndex(), make(chan store.TreeChangeEvent, 1), nil)
	li.SetEmitSuppressed(true)
	att := attestation.NewHandler()
	att.SetupStore(cs, li, "")
	q := quorum.NewHandler()
	q.SetupStore(cs, li, "")
	q.SetupAttestation(att)
	h := NewHandler()
	h.SetupStore(cs, li, "")
	if err := h.SetupSubstrate(att, q); err != nil {
		t.Fatal(err)
	}
	installOwnGrantUnwired(t, cs, li)
	return &contactSeat{d10: &d10{t: t, cs: cs, li: li, att: att, q: q}, h: h}, li
}

func mergeInOrder(t *testing.T, s *contactSeat, scoped bool, binds []struct {
	path string
	h    hash.Hash
}) {
	t.Helper()
	hctx := &handler.HandlerContext{Store: s.cs, LocationIndex: s.li}
	hctx.WriteBinds = map[hash.Hash]struct{}{}
	for _, b := range binds {
		hctx.WriteBinds[b.h] = struct{}{}
	}
	if scoped {
		hctx.WriteScope = &store.WriteScope{}
	}
	for _, b := range binds {
		if _, err := hctx.TreeSet(b.path, b.h, "merge"); err != nil {
			t.Fatal(err)
		}
	}
	if scoped {
		hctx.WriteScope.Finish()
	}
}

// Case 1: a contact with no entry for the handle receives, in one merge, the
// victim quorum's publish (signed by its handle) and Q's correct recovery of
// that handle (signed by K of the publish's set and of Q's current set).
func TestMergeOrder_PublishAndRecoveryInOneMerge(t *testing.T) {
	for _, recoveryFirst := range []bool{false, true} {
		s, li := newHookedContactSeat(t)
		a, hk, nk := s.k(0x21), s.k(0x22), s.k(0x23)
		q := s.quorumOf(a)
		handle := hk.id.ContentHash
		cert := s.handleCert(q, handle, a)

		// The publish: carried, signed by a and hk (signatures bound), the
		// publish itself not yet bound.
		props, _ := types.EncodeProperties(types.QuorumPublishProperties{Kind: types.KindQuorumPublish,
			Signers: []hash.Hash{a.id.ContentHash}, Threshold: 1, PublishedHandle: &handle})
		pub := s.put(types.AttestationData{Attesting: q, Attested: q, Properties: props})
		s.sign(a.kp, a.id, pub)
		s.sign(hk.kp, hk.id, pub)

		// Q's recovery of the handle onto nk, signed by a: carried, unbound.
		rh, ra := s.lifecycle(types.KindIdentityRotationRecovery, q, nk.id.ContentHash, cert, &handle, a)
		if err := IdentityVerifyCert(s.cs, s.li, s.h.selfPeer(), s.att.Index(), s.q, rh, ra); err != nil {
			t.Fatalf("fixture: the recovery does not verify: %v", err)
		}

		li.AddNamedSyncHook("identity/process-attestation", s.h.OnTreeChange)
		pubB := struct {
			path string
			h    hash.Hash
		}{quorum.QuorumEventPath(q, pub), pub}
		recB := struct {
			path string
			h    hash.Hash
		}{publicCertPath(rh), rh}
		order := []struct {
			path string
			h    hash.Hash
		}{pubB, recB}
		if recoveryFirst {
			order = order[:0]
			order = append(order, recB, pubB)
		}
		mergeInOrder(t, s, true, order)

		if s.cached(handle) != pub {
			t.Errorf("recovery first=%v: the publish did not seed contacts/{hex(h)}", recoveryFirst)
		}
		if got, ok := li.Get(publicCertPath(rh)); !ok || got != rh {
			t.Errorf("recovery first=%v: a correct recovery was unbound (bound=%v); judged now: %v",
				recoveryFirst, ok, s.applies(rh, ra))
		}
	}
}

// Case 2: one merge binds a quorum's definition and the controller cert it
// issued (its member's signature already bound).
func TestMergeOrder_QuorumAndItsCertInOneMerge(t *testing.T) {
	for _, certFirst := range []bool{false, true} {
		s, li := newHookedContactSeat(t)
		a, hk := s.k(0x31), s.k(0x32)
		qEnt, _ := types.QuorumData{Signers: []hash.Hash{a.id.ContentHash}, Threshold: 1}.ToEntity()
		s.cs.Put(qEnt)
		certA := makeIdentityCert(qEnt.ContentHash, hk.id.ContentHash, types.FunctionController, types.ModePublic)
		cert := s.put(certA)
		s.sign(a.kp, a.id, cert)

		li.AddNamedSyncHook("identity/process-attestation", s.h.OnTreeChange)
		qB := struct {
			path string
			h    hash.Hash
		}{quorum.QuorumPath(qEnt.ContentHash), qEnt.ContentHash}
		cB := struct {
			path string
			h    hash.Hash
		}{publicCertPath(cert), cert}
		order := []struct {
			path string
			h    hash.Hash
		}{qB, cB}
		if certFirst {
			order = order[:0]
			order = append(order, cB, qB)
		}
		mergeInOrder(t, s, true, order)

		if got, ok := li.Get(publicCertPath(cert)); !ok || got != cert {
			t.Errorf("cert first=%v: a correct cert was unbound; verifies now: %v", certFirst,
				IdentityVerifyCert(s.cs, s.li, s.h.selfPeer(), s.att.Index(), s.q, cert, certA))
		}
	}
}

// The control: deferring a verdict defers nothing a refusal owes. A recovery
// signed by a key outside the quorum, in one merge with the publish it would
// answer to, is unbound once the merge finishes, in either order.
func TestMergeOrder_AnIncorrectRecoveryInTheSameMergeIsStillUnbound(t *testing.T) {
	for _, recoveryFirst := range []bool{false, true} {
		s, li := newHookedContactSeat(t)
		a, hk, nk, stranger := s.k(0x41), s.k(0x42), s.k(0x43), s.k(0x44)
		q := s.quorumOf(a)
		handle := hk.id.ContentHash
		cert := s.handleCert(q, handle, a)
		props, _ := types.EncodeProperties(types.QuorumPublishProperties{Kind: types.KindQuorumPublish,
			Signers: []hash.Hash{a.id.ContentHash}, Threshold: 1, PublishedHandle: &handle})
		pub := s.put(types.AttestationData{Attesting: q, Attested: q, Properties: props})
		s.sign(a.kp, a.id, pub)
		s.sign(hk.kp, hk.id, pub)
		rh, _ := s.lifecycle(types.KindIdentityRotationRecovery, q, nk.id.ContentHash, cert, &handle, stranger)

		li.AddNamedSyncHook("identity/process-attestation", s.h.OnTreeChange)
		pubB := struct {
			path string
			h    hash.Hash
		}{quorum.QuorumEventPath(q, pub), pub}
		recB := struct {
			path string
			h    hash.Hash
		}{publicCertPath(rh), rh}
		order := []struct {
			path string
			h    hash.Hash
		}{pubB, recB}
		if recoveryFirst {
			order = order[:0]
			order = append(order, recB, pubB)
		}
		mergeInOrder(t, s, true, order)

		if s.cached(handle) != pub {
			t.Fatalf("recovery first=%v: fixture: the publish did not seed, so the row cannot show the refusal is the signature's", recoveryFirst)
		}
		if _, ok := li.Get(publicCertPath(rh)); ok {
			t.Errorf("recovery first=%v: a recovery signed outside the quorum stayed bound after the merge finished", recoveryFirst)
		}
	}
}

// Repair set §7.2's second sentence: the order in which one write binds its
// statements changes no verdict "or any side effect". Re-judging only what
// was refused is not enough once accepting a statement moves a contacts entry
// another statement's verdict reads (item 54). One merge carries:
//
//   - R: Q's recovery of its cert for h onto k1, signed by Q and by k1, so it
//     moves the entry for k1 to Q's publish;
//   - X: Q′'s recovery naming old_handle k1, against the entry for k1 that
//     Q′'s own publish (signed by k1) seeded before the merge.
//
// Both are recoveries, so nothing but bind order separates them. Judged X
// first, X passes against Q′'s entry and is never judged again after R moves
// it; judged R first, X is refused. The tree the merge leaves has the entry
// at Q's publish, so X is refused in both orders and R is bound in both.
func TestMergeOrder_TwoStatementsReadingOneEntry(t *testing.T) {
	type bind = struct {
		path string
		h    hash.Hash
	}
	for _, xFirst := range []bool{false, true} {
		s, li := newHookedContactSeat(t)
		v := s.victim(0x51)
		k1 := s.k(0x53)
		b := s.k(0x54)
		qq := s.quorumOf(b)
		k1h := k1.id.ContentHash
		qqCert := s.handleCert(qq, k1h, b)
		qqPub := s.publish(qq, []key{b}, nil, k1h, b, k1)
		if s.h.seedContactsCache(qq) != qqPub || s.cached(k1h) != qqPub {
			t.Fatal("fixture: Q′'s publish signed by k1 did not seed the entry for k1")
		}
		old := v.hk.id.ContentHash
		rh, ra := s.lifecycle(types.KindIdentityRotationRecovery, v.q, k1h, v.cert, &old, v.a, k1)
		xh, xa := s.lifecycle(types.KindIdentityRotationRecovery, qq, s.k(0x55).id.ContentHash, qqCert, &k1h, b)
		if err := s.applies(xh, xa); err != nil {
			t.Fatalf("fixture: before the merge, Q′'s recovery does not apply against Q′'s entry: %v", err)
		}
		if err := s.applies(rh, ra); err != nil {
			t.Fatalf("fixture: Q's recovery does not apply: %v", err)
		}

		li.AddNamedSyncHook("identity/process-attestation", s.h.OnTreeChange)
		rB, xB := bind{publicCertPath(rh), rh}, bind{publicCertPath(xh), xh}
		order := []bind{rB, xB}
		if xFirst {
			order = []bind{xB, rB}
		}
		mergeInOrder(t, s, true, order)

		if got, ok := li.Get(publicCertPath(rh)); !ok || got != rh {
			t.Errorf("X first=%v: Q's recovery signed by Q and k1 was unbound", xFirst)
		}
		if s.cached(k1h) != v.pub {
			t.Errorf("X first=%v: the entry for k1 is %v, want Q's publish (R moves it, k1 consented)", xFirst, s.cached(k1h))
		}
		if _, ok := li.Get(publicCertPath(xh)); ok {
			t.Errorf("X first=%v: Q′'s recovery stayed bound though the merge left the entry for k1 at Q's publish; judged now: %v",
				xFirst, s.applies(xh, xa))
		}
	}
}
