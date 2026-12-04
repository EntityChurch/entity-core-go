package quorum

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/attestation"
)

// create, update and publish bind at paths the handler derives — the
// quorum's own, and an event beneath it — that dispatch never saw. Each is
// §6.8 row 1: the caller's capability AND the serve bound must cover it
// (rust G-R34-2, py SA-PY-102). Until 2026-11-03 TreeSet fell back to the
// handler's own grant, which QUORUM does not have, so a caller holding only
// system/quorum/{q} wrote under …/event/.

type derivedPathSeat struct {
	kp       crypto.Keypair
	identity entity.Entity
	callerID entity.Entity
	cs       *store.MemoryContentStore
	li       store.LocationIndex
	q        *Handler
}

func newDerivedPathSeat(t *testing.T) *derivedPathSeat {
	t.Helper()
	kp, _ := crypto.Generate()
	identity, _ := kp.IdentityEntity()
	caller, _ := crypto.Generate()
	callerID, _ := caller.IdentityEntity()
	cs := store.NewMemoryContentStore()
	cs.Put(identity)
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
	att := attestation.NewHandler()
	att.SetupStore(cs, li, kp.PeerID())
	q := NewHandler()
	q.SetupStore(cs, li, kp.PeerID())
	q.SetupAttestation(att)
	return &derivedPathSeat{kp: kp, identity: identity, callerID: callerID, cs: cs, li: li, q: q}
}

// call runs op as a caller holding a capability over resource only, with
// the serve bound the dispatcher would compute from QUORUM's own manifest
// (never a fixture's: a fixture-supplied bound is how rust's first fix
// refused every wire update while every in-process row stayed green).
func (s *derivedPathSeat) call(t *testing.T, op string, params entity.Entity, resource string) (uint, string) {
	t.Helper()
	callerCap, err := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{handlerPattern}},
			Operations: types.CapabilityScope{Include: []string{op}},
			Resources:  types.CapabilityScope{Include: []string{resource}},
		}},
		Granter: types.SingleSigGranter(s.identity.ContentHash),
		Grantee: s.callerID.ContentHash,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	bound := capability.ServeBound(s.q.Manifest().MaxScope, types.CapabilityTokenData{})
	resp, err := s.q.Handle(context.Background(), &handler.Request{Operation: op, Params: params,
		Context: &handler.HandlerContext{Origin: handler.OriginPeer, Store: s.cs, LocationIndex: s.li, LocalPeerID: s.kp.PeerID(),
			Resource:   namedQuorum(t, op, params),
			AuthorHash: s.callerID.ContentHash, CallerCapability: callerCap,
			HandlerPattern: handlerPattern, ServeBound: bound.Grants}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status == 200 {
		return 200, ""
	}
	var e types.ErrorData
	if ecf.Decode(resp.Result.Data, &e) != nil {
		t.Fatalf("%s: undecodable error body at %d", op, resp.Status)
	}
	return resp.Status, e.Code
}

func (s *derivedPathSeat) createQuorum(t *testing.T, signer hash.Hash) hash.Hash {
	t.Helper()
	qd := types.QuorumData{Signers: []hash.Hash{signer}, Threshold: 1}
	params, err := types.QuorumCreateRequestData{QuorumData: qd}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if status, code := s.call(t, "create", params, "system/quorum/*"); status != 200 {
		t.Fatalf("create under system/quorum/* → %d %q, want 200", status, code)
	}
	ent, _ := qd.ToEntity()
	return ent.ContentHash
}

func TestDerivedPath_UpdateAndPublishCheckTheEventPathAgainstTheCaller(t *testing.T) {
	s := newDerivedPathSeat(t)
	q := s.createQuorum(t, s.callerID.ContentHash)
	qPath := QuorumPath(q)

	upd, _ := types.QuorumUpdateRequestData{QuorumID: q, NewSigners: []hash.Hash{s.callerID.ContentHash}, NewThreshold: 1}.ToEntity()
	pub, _ := types.QuorumPublishRequestData{QuorumID: q, Signers: []hash.Hash{s.callerID.ContentHash}, Threshold: 1}.ToEntity()
	for _, c := range []struct {
		op     string
		params entity.Entity
	}{{"update", upd}, {"publish", pub}} {
		// The quorum's path alone: the event beneath it is not covered.
		if status, code := s.call(t, c.op, c.params, qPath); status != 403 || code != "capability_denied" {
			t.Fatalf("%s holding only %s → %d %q, want 403 capability_denied", c.op, qPath, status, code)
		}
		// Control: the quorum's subtree covers the event, and the real
		// serve bound admits it.
		if status, code := s.call(t, c.op, c.params, qPath+"/*"); status != 200 {
			t.Fatalf("control: %s holding %s/* → %d %q, want 200", c.op, qPath, status, code)
		}
	}
}

func TestDerivedPath_CreateChecksTheQuorumPathAgainstTheCaller(t *testing.T) {
	s := newDerivedPathSeat(t)
	qd := types.QuorumData{Signers: []hash.Hash{s.callerID.ContentHash}, Threshold: 1}
	params, _ := types.QuorumCreateRequestData{QuorumData: qd}.ToEntity()
	if status, code := s.call(t, "create", params, "system/other/*"); status != 403 || code != "capability_denied" {
		t.Fatalf("create holding no system/quorum path → %d %q, want 403 capability_denied", status, code)
	}
	if _, bound := s.li.Get(QuorumPath(func() hash.Hash { e, _ := qd.ToEntity(); return e.ContentHash }())); bound {
		t.Fatal("a refused create bound the quorum")
	}
}

// QUORUM §6.6 defines no code for a malformed quorum: 400's default
// (companion DRAFT 12 item 38's code slot). invalid_quorum was the fifth
// undefined spelling (py G-PY-03a-2).
func TestDerivedPath_AMalformedQuorumIsInvalidRequest(t *testing.T) {
	s := newDerivedPathSeat(t)
	qd := types.QuorumData{Signers: []hash.Hash{s.callerID.ContentHash}, Threshold: 2}
	params, _ := types.QuorumCreateRequestData{QuorumData: qd}.ToEntity()
	if status, code := s.call(t, "create", params, "system/quorum/*"); status != 400 || code != "invalid_request" {
		t.Fatalf("create with threshold > |signers| → %d %q, want 400 invalid_request", status, code)
	}
}
