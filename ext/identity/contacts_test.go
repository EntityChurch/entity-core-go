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

// Companion DRAFT 14 item 46 and §9.4: a cached anchor belongs to the
// handle's quorum, is set once, and moves only along its chain. Its §4 rows,
// in-process, at a contact that holds the quorums' chains.

type contactSeat struct {
	*d10
	h *Handler
}

func newContactSeat(t *testing.T) *contactSeat {
	t.Helper()
	cs, li := store.NewMemoryContentStore(), store.NewMemoryLocationIndex()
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
	return &contactSeat{d10: &d10{t: t, cs: cs, li: li, att: att, q: q}, h: h}
}

type key struct {
	kp crypto.Keypair
	id entity.Entity
}

func (s *contactSeat) k(b byte) key {
	kp, id := s.key(b)
	return key{kp, id}
}

// quorumOf is a 1-of-1 quorum over k.
func (s *contactSeat) quorumOf(k key) hash.Hash {
	return s.quorum(types.QuorumData{Signers: []hash.Hash{k.id.ContentHash}, Threshold: 1})
}

// handleCert binds q's controller cert for handle, signed by k, at its
// public tier path.
func (s *contactSeat) handleCert(q, handle hash.Hash, k key) hash.Hash {
	a := makeIdentityCert(q, handle, types.FunctionController, types.ModePublic)
	h := s.put(a)
	s.li.Set(publicCertPath(h), h)
	s.sign(k.kp, k.id, h)
	return h
}

// publish binds a quorum-publish of q naming signers (K = 1) and handle,
// superseding supersedes when set, signed by signedBy.
func (s *contactSeat) publish(q hash.Hash, signers []key, supersedes *hash.Hash, handle hash.Hash, signedBy ...key) hash.Hash {
	var ids []hash.Hash
	for _, k := range signers {
		ids = append(ids, k.id.ContentHash)
	}
	props, _ := types.EncodeProperties(types.QuorumPublishProperties{Kind: types.KindQuorumPublish, Signers: ids, Threshold: 1, PublishedHandle: &handle})
	h := s.put(types.AttestationData{Attesting: q, Attested: q, Properties: props, Supersedes: supersedes})
	s.li.Set(quorum.QuorumEventPath(q, h), h)
	for _, k := range signedBy {
		s.sign(k.kp, k.id, h)
	}
	return h
}

// update binds a quorum-update of q to [to], signed by signedBy.
func (s *contactSeat) update(q hash.Hash, to key, signedBy key) {
	props, _ := types.EncodeProperties(types.QuorumUpdateProperties{Kind: types.KindQuorumUpdate, NewSigners: []hash.Hash{to.id.ContentHash}, NewThreshold: 1})
	h := s.put(types.AttestationData{Attesting: q, Attested: q, Properties: props})
	s.li.Set(quorum.QuorumEventPath(q, h), h)
	s.sign(signedBy.kp, signedBy.id, h)
}

func (s *contactSeat) cached(handle hash.Hash) hash.Hash {
	h, _ := s.li.Get(contactsQuorumPublishPath(handle))
	return h
}

// recovery is q's identity-rotation-recovery of oldHandle, signed by signedBy.
func (s *contactSeat) recovery(q, oldHandle hash.Hash, signedBy key) (hash.Hash, types.AttestationData) {
	props, _ := types.EncodeProperties(types.IdentityRotationRecoveryProperties{
		Kind: types.KindIdentityRotationRecovery, TargetCert: makeFakeHash(0x77), OldHandle: &oldHandle})
	a := types.AttestationData{Attesting: q, Attested: makeFakeHash(0x78), Properties: props}
	h := s.put(a)
	s.sign(signedBy.kp, signedBy.id, h)
	return h, a
}

// arrive runs identity's tree hook as a sync arrival of path → h.
func (s *contactSeat) arrive(path string, h hash.Hash) {
	s.h.OnTreeChange(store.TreeChangeEvent{Path: path, Hash: h, ChangeType: store.ChangeCreated,
		Context: &store.MutationContext{Operation: "merge"}})
}

// A publish seeds only its own handle. A publish by Q′ naming the handle of
// an identity whose controller cert is Q's → nothing is seeded at
// contacts/{hex(h)}. Control: Q's publish → seeded. A recovery by Q′ against
// Q's cached publish → refused; Q's own → accepted; none cached → refused.
func TestCompanionD14_APublishSeedsOnlyItsOwnHandle(t *testing.T) {
	s := newContactSeat(t)
	a, b := s.k(0x41), s.k(0x42)
	q, qq := s.quorumOf(a), s.quorumOf(b)
	hk := s.k(0x43)
	handle := hk.id.ContentHash
	s.handleCert(q, handle, a)

	s.publish(qq, []key{b}, nil, handle, b)
	if got := s.h.seedContactsCache(qq); !got.IsZero() || !s.cached(handle).IsZero() {
		t.Fatal("another quorum's publish seeded a handle whose controller cert is Q's")
	}
	p := s.publish(q, []key{a}, nil, handle, a, hk)
	if got := s.h.seedContactsCache(q); got != p || s.cached(handle) != p {
		t.Fatalf("control: Q's own publish, signed by its handle, did not seed it (got %v, cached %v)", got, s.cached(handle))
	}

	rh, ra := s.recovery(qq, handle, b)
	if err := recoveryAnchored(s.cs, s.li, s.q, rh, ra); err == nil {
		t.Fatal("a recovery by Q′ was accepted against Q's cached publish")
	}
	// Q″ shares Q's key, so the cached publish's K-of-N admits its
	// signature: only §9.4's attesting comparison refuses it.
	qqq := s.quorum(types.QuorumData{Signers: []hash.Hash{a.id.ContentHash}, Threshold: 1, Name: "same-key"})
	rh, ra = s.recovery(qqq, handle, a)
	if err := recoveryAnchored(s.cs, s.li, s.q, rh, ra); err == nil {
		t.Fatal("a recovery by another quorum with the same key was accepted against Q's cached publish")
	}
	rh, ra = s.recovery(q, handle, a)
	if err := recoveryAnchored(s.cs, s.li, s.q, rh, ra); err != nil {
		t.Fatalf("control: Q's recovery against its own cached publish refused: %v", err)
	}
	other := s.k(0x44).id.ContentHash
	rh, ra = s.recovery(q, other, a)
	if err := recoveryAnchored(s.cs, s.li, s.q, rh, ra); err == nil {
		t.Fatal("a recovery with no cached publish for its old_handle was accepted (§9.4 is fail-closed)")
	}
}

// A cached anchor is not overwritten. A contact with P cached receives a
// publish that verifies by agreement with its current set and does not
// supersede P → the cache still holds P. Control: a successor of P whose
// link verifies → it replaces P.
func TestCompanionD14_ACachedAnchorIsNotOverwritten(t *testing.T) {
	build := func() (*contactSeat, hash.Hash, hash.Hash, key, key) {
		s := newContactSeat(t)
		a, n := s.k(0x51), s.k(0x52)
		q := s.quorumOf(a)
		hk := s.k(0x53)
		handle := hk.id.ContentHash
		cert := s.handleCert(q, handle, a)
		p := s.publish(q, []key{a}, nil, handle, a, hk)
		if s.h.seedContactsCache(q) != p {
			t.Fatal("fixture: P did not seed")
		}
		s.update(q, n, a)
		// The handle cert is Q's statement, judged over Q's current set
		// (item 26): after U it verifies only once N signs it too. Without
		// this no publish seeds after U, whatever it names.
		s.sign(n.kp, n.id, cert)
		return s, q, p, a, n
	}

	s, q, p, _, n := build()
	handle := s.k(0x53).id.ContentHash
	agree := s.publish(q, []key{n}, nil, handle, n, s.k(0x53))
	if hd, err := s.q.PublishHead(t.Context(), q, 0); err != nil || hd == nil || hd.Hash != agree {
		t.Fatalf("fixture: the agreeing publish is not the head (%v, %v)", hd, err)
	}
	s.h.seedContactsCache(q)
	if s.cached(handle) != p {
		t.Fatal("a publish that agrees with the current set and does not supersede P replaced the cached anchor")
	}

	s, q, p, a, n := build()
	succ := s.publish(q, []key{n}, &p, handle, a, n)
	if s.h.seedContactsCache(q) != succ || s.cached(handle) != succ {
		t.Fatal("control: a successor of P whose link verifies did not replace it")
	}
}

// Seeding runs when the publish arrives through identity's tree hook, and a
// handle cert arriving no longer completes anything (companion DRAFT 15 item
// 54 withdrew DRAFT 14's cert condition).
func TestCompanionD15_SeedingRunsOnThePublishsArrival(t *testing.T) {
	s := newContactSeat(t)
	a, hk := s.k(0x61), s.k(0x62)
	q := s.quorumOf(a)
	handle := hk.id.ContentHash
	p := s.publish(q, []key{a}, nil, handle, a, hk)
	s.arrive(quorum.QuorumEventPath(q, p), p)
	if s.cached(handle) != p {
		t.Fatal("a publish its handle signed did not seed on arrival, with no handle cert held")
	}
}

// TestContactsSeedRunsUnderIdentitysGrant — row 64 arm (d) at the contacts
// cache (core -C Am. 8 §14): seeding is IDENTITY's own code, run from the
// sync hook on a publish another party sent, so it writes under IDENTITY's
// grant. A grant that does not cover contacts/* seeds nothing and records a
// failure observation; before this the write went to the raw index and
// nothing judged it. Control: the declared grant seeds.
func TestContactsSeedRunsUnderIdentitysGrant(t *testing.T) {
	s := newContactSeat(t)
	var narrow []string
	for _, r := range OwnCodeScope()[0].Resources.Include {
		if r != "system/identity/contacts/*" {
			narrow = append(narrow, r)
		}
	}
	if len(narrow) == len(OwnCodeScope()[0].Resources.Include) {
		t.Fatal("fixture: IDENTITY's grant names no contacts/* entry to withhold")
	}
	scope := OwnCodeScope()
	scope[0].Resources.Include = narrow
	grant, _ := types.CapabilityTokenData{Grants: scope}.ToEntity()
	s.cs.Put(grant)
	s.li.Set(handler.GrantPath(handlerPattern), grant.ContentHash)

	a, hk := s.k(0x51), s.k(0x53)
	q := s.quorumOf(a)
	handle := hk.id.ContentHash
	s.handleCert(q, handle, a)
	p := s.publish(q, []key{a}, nil, handle, a, hk)
	if got := s.h.seedContactsCache(q); !got.IsZero() || !s.cached(handle).IsZero() {
		t.Fatalf("a grant without contacts/* seeded the entry (got %v, cached %v)", got, s.cached(handle))
	}
	if len(s.li.List("system/identity/events/")) == 0 {
		t.Error("the refused seed recorded no failure observation")
	}

	installOwnGrantUnwired(t, s.cs, s.li)
	if got := s.h.seedContactsCache(q); got != p || s.cached(handle) != p {
		t.Fatalf("control: the declared grant did not seed (got %v, cached %v)", got, s.cached(handle))
	}
}
