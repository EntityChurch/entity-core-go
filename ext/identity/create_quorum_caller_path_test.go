package identity

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/attestation"
	"go.entitychurch.org/entity-core-go/ext/quorum"
)

// identity:create_quorum composes quorum.Create in-process. The quorum's
// path is §6.8 row 1, checked in the frame of the extension whose namespace
// it lands in — system/quorum create at system/quorum/{hex(q)} — under
// IDENTITY's serve bound, both read from the real manifest (companion DRAFT
// 14 item 45, its §4 row "the frame of a composed write"). A caller whose
// grant names system/identity create_quorum over system/quorum/* and no
// system/quorum create → 403, and no quorum is bound. Control: with
// system/quorum create over the same path → 200.
//
// History: at 428b73f QUORUM checked with the composer's context and its own
// operation, which no caller holds; at 06dc70d it was checked as
// system/identity create_quorum, which made an IDENTITY grant a second grant
// of quorum creation that QUORUM's own grants cannot see.
func TestCreateQuorumChecksTheQuorumPathInQuorumsFrame(t *testing.T) {
	kp, _ := crypto.Generate()
	identity, _ := kp.IdentityEntity()
	caller, _ := crypto.Generate()
	callerID, _ := caller.IdentityEntity()
	cs := store.NewMemoryContentStore()
	cs.Put(identity)
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
	att := attestation.NewHandler()
	att.SetupStore(cs, li, kp.PeerID())
	q := quorum.NewHandler()
	q.SetupStore(cs, li, kp.PeerID())
	q.SetupAttestation(att)
	h := NewHandler()
	h.SetupAuthority(kp, identity)
	h.SetupStore(cs, li, kp.PeerID())
	installOwnGrant(t, h)
	if err := h.SetupSubstrate(att, q); err != nil {
		t.Fatal(err)
	}
	bound := capability.ServeBound(h.Manifest().MaxScope, types.CapabilityTokenData{})

	grant := func(handlerPat, op, resource string) types.GrantEntry {
		return types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{handlerPat}},
			Operations: types.CapabilityScope{Include: []string{op}},
			Resources:  types.CapabilityScope{Include: []string{resource}},
		}
	}
	run := func(signer byte, grants ...types.GrantEntry) (uint, string, hash.Hash) {
		t.Helper()
		callerCap, err := types.CapabilityTokenData{
			Grants:  grants,
			Granter: types.SingleSigGranter(identity.ContentHash),
			Grantee: callerID.ContentHash,
		}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		var raw [33]byte
		raw[1] = signer
		s, _ := hash.FromBytes(raw[:])
		qd := types.QuorumData{Signers: []hash.Hash{s}, Threshold: 1}
		qEnt, _ := qd.ToEntity()
		params, _ := types.IdentityCreateQuorumRequestData{QuorumData: qd}.ToEntity()
		resp, err := h.Handle(context.Background(), &handler.Request{Operation: "create_quorum", Params: params,
			Context: &handler.HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: kp.PeerID(),
				AuthorHash: callerID.ContentHash, CallerCapability: callerCap,
				HandlerPattern: handlerPattern, ServeBound: bound.Grants}})
		if err != nil {
			t.Fatal(err)
		}
		if resp.Status == 200 {
			return 200, "", qEnt.ContentHash
		}
		var e types.ErrorData
		_ = ecf.Decode(resp.Result.Data, &e)
		return resp.Status, e.Code, qEnt.ContentHash
	}
	invoke := grant(handlerPattern, "create_quorum", "system/quorum/*")
	st, code, q1 := run(1, invoke)
	if st != 403 || code != "capability_denied" {
		t.Fatalf("create_quorum holding system/identity create_quorum alone → %d %q, want 403 capability_denied", st, code)
	}
	if _, bound := li.Get(quorum.QuorumPath(q1)); bound {
		t.Fatal("a refused create_quorum bound the quorum")
	}
	if st, code, _ := run(2, invoke, grant("system/quorum", "create", "system/quorum/*")); st != 200 {
		t.Fatalf("control: create_quorum holding system/quorum create over system/quorum/* → %d %q, want 200", st, code)
	}
	if st, code, _ := run(3, invoke, grant("system/quorum", "create", "system/other/*")); st != 403 || code != "capability_denied" {
		t.Fatalf("system/quorum create over another path → %d %q, want 403 capability_denied", st, code)
	}
}

// quorum.Create with no authorizer refuses: a composer that forgets to
// check its caller's derived path does not write unchecked.
func TestQuorumCreateWithNoAuthorizerRefuses(t *testing.T) {
	kp, _ := crypto.Generate()
	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
	q := quorum.NewHandler()
	q.SetupStore(cs, li, kp.PeerID())
	var raw [33]byte
	raw[1] = 7
	s, _ := hash.FromBytes(raw[:])
	qd := types.QuorumData{Signers: []hash.Hash{s}, Threshold: 1}
	params, _ := types.QuorumCreateRequestData{QuorumData: qd}.ToEntity()
	resp, err := q.Create(&handler.HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: kp.PeerID()}, params, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status == 200 {
		t.Fatal("quorum.Create with a nil authorizer answered 200")
	}
	ent, _ := qd.ToEntity()
	if _, bound := li.Get(quorum.QuorumPath(ent.ContentHash)); bound {
		t.Fatal("quorum.Create with a nil authorizer bound the quorum")
	}
}

// Repair set §7.8: create_quorum writes no peer_config, whatever the caller
// holds. The trust anchor has one writer, configure. On a fresh peer the
// quorum is bound and system/identity/peer-config stays unbound, even for a
// caller whose capability covers that path; on a peer with a record, the
// record is unchanged. (At afd9968 go seeded trusts_quorum here under the
// caller's access; the seed outlived the caller, which §7.6 closed for
// configure.)
func TestCreateQuorumWritesNoPeerConfig(t *testing.T) {
	kp, _ := crypto.Generate()
	identity, _ := kp.IdentityEntity()
	caller, _ := crypto.Generate()
	callerID, _ := caller.IdentityEntity()
	cs := store.NewMemoryContentStore()
	cs.Put(identity)
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
	att := attestation.NewHandler()
	att.SetupStore(cs, li, kp.PeerID())
	q := quorum.NewHandler()
	q.SetupStore(cs, li, kp.PeerID())
	q.SetupAttestation(att)
	h := NewHandler()
	h.SetupAuthority(kp, identity)
	h.SetupStore(cs, li, kp.PeerID())
	installOwnGrant(t, h)
	if err := h.SetupSubstrate(att, q); err != nil {
		t.Fatal(err)
	}
	bound := capability.ServeBound(h.Manifest().MaxScope, types.CapabilityTokenData{})
	// Everything a caller could hold that bears on the record: create_quorum
	// and configure over all of system/identity, and system/quorum create.
	callerCap, err := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{handlerPattern}},
			Operations: types.CapabilityScope{Include: []string{"create_quorum", "configure"}},
			Resources:  types.CapabilityScope{Include: []string{"system/quorum/*", "system/identity/*"}},
		}, {
			Handlers:   types.CapabilityScope{Include: []string{"system/quorum"}},
			Operations: types.CapabilityScope{Include: []string{"create"}},
			Resources:  types.CapabilityScope{Include: []string{"system/quorum/*"}},
		}},
		Granter: types.SingleSigGranter(identity.ContentHash),
		Grantee: callerID.ContentHash,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	create := func(signer byte) hash.Hash {
		t.Helper()
		var raw [33]byte
		raw[1] = signer
		s, _ := hash.FromBytes(raw[:])
		qd := types.QuorumData{Signers: []hash.Hash{s}, Threshold: 1}
		params, _ := types.IdentityCreateQuorumRequestData{QuorumData: qd}.ToEntity()
		resp, err := h.Handle(context.Background(), &handler.Request{Operation: "create_quorum", Params: params,
			Context: &handler.HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: kp.PeerID(),
				AuthorHash: callerID.ContentHash, CallerCapability: callerCap,
				HandlerPattern: handlerPattern, ServeBound: bound.Grants}})
		if err != nil || resp.Status != 200 {
			t.Fatalf("create_quorum: %v %v", resp, err)
		}
		r, err := types.IdentityCreateQuorumResultDataFromEntity(resp.Result)
		if err != nil {
			t.Fatal(err)
		}
		return r.QuorumID
	}
	q1 := create(1)
	if _, bound := li.Get(quorum.QuorumPath(q1)); !bound {
		t.Fatal("create_quorum bound no quorum")
	}
	if _, ok := li.Get(identityPeerConfigPath); ok {
		t.Fatal("create_quorum on a fresh peer bound system/identity/peer-config; the trust anchor has one writer, configure (repair set §7.8)")
	}
	rec, err := types.IdentityPeerConfigData{TrustsQuorum: q1}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	cs.Put(rec)
	if err := li.Set(identityPeerConfigPath, rec.ContentHash); err != nil {
		t.Fatal(err)
	}
	create(2)
	if now, _ := li.Get(identityPeerConfigPath); now != rec.ContentHash {
		t.Fatal("create_quorum on a peer with a peer-config changed the record (repair set §7.8)")
	}
}
