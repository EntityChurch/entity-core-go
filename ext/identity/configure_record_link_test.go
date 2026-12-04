package identity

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
	"go.entitychurch.org/entity-core-go/ext/quorum"
)

// IDENTITY repair set §7.6 (arch ROUTING-2026-11-07-b Q1, cut B B-7): a
// configure at a caller's request is a stored record — peer_config carries
// minted_under and an expires_at no later than the caller's — and every
// controller-cap mint that reads it checks that link. The controller cap is
// this peer's grant: no parent, no minted_under, expires_at ≤ the record's.

// recordFixture is one configured peer, its trusted quorum (one member), and
// a caller holding a capability this peer granted it.
type recordFixture struct {
	t        *testing.T
	cs       store.ContentStore
	li       store.LocationIndex
	kp       crypto.Keypair
	local    entity.Entity
	att      *attestation.Handler
	q        *quorum.Handler
	h        *Handler
	member   crypto.Keypair
	memberID entity.Entity
	qID      hash.Hash
	callerID entity.Entity
}

func newRecordFixture(t *testing.T) *recordFixture {
	t.Helper()
	f := &recordFixture{t: t}
	f.kp, _ = crypto.Generate()
	f.local, _ = f.kp.IdentityEntity()
	f.cs = store.NewMemoryContentStore()
	f.li = store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(f.kp.PeerID()))
	f.cs.Put(f.local)
	f.att = attestation.NewHandler()
	f.att.SetupStore(f.cs, f.li, f.kp.PeerID())
	f.q = quorum.NewHandler()
	f.q.SetupStore(f.cs, f.li, f.kp.PeerID())
	f.q.SetupAttestation(f.att)
	f.h = NewHandler()
	f.h.SetupAuthority(f.kp, f.local)
	f.h.SetupStore(f.cs, f.li, f.kp.PeerID())
	if err := f.h.SetupSubstrate(f.att, f.q); err != nil {
		t.Fatal(err)
	}
	f.member, _ = crypto.Generate()
	f.memberID, _ = f.member.IdentityEntity()
	f.cs.Put(f.memberID)
	qEnt, _ := types.QuorumData{Signers: []hash.Hash{f.memberID.ContentHash}, Threshold: 1}.ToEntity()
	f.cs.Put(qEnt)
	f.li.Set(quorum.QuorumPath(qEnt.ContentHash), qEnt.ContentHash)
	f.qID = qEnt.ContentHash
	caller, _ := crypto.Generate()
	f.callerID, _ = caller.IdentityEntity()
	f.cs.Put(f.callerID)
	return f
}

func grantOn(res string) types.GrantEntry {
	return types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{res}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
	}
}

// callerCap is a capability this peer granted the caller, over system/type/*.
func (f *recordFixture) callerCap(expiresAt *uint64) entity.Entity {
	ent, err := types.CapabilityTokenData{
		Grants:    []types.GrantEntry{grantOn("system/type/*")},
		Granter:   types.SingleSigGranter(f.local.ContentHash),
		Grantee:   f.callerID.ContentHash,
		ExpiresAt: expiresAt,
	}.ToEntity()
	if err != nil {
		f.t.Fatal(err)
	}
	return ent
}

func (f *recordFixture) hctx(callerCap entity.Entity) *handler.HandlerContext {
	return &handler.HandlerContext{Store: f.cs, LocationIndex: f.li, LocalPeerID: f.kp.PeerID(),
		AuthorHash: f.callerID.ContentHash, CallerCapability: callerCap}
}

func (f *recordFixture) configure(callerCap entity.Entity, req types.IdentityConfigureRequestData) (uint, string) {
	f.t.Helper()
	params, err := req.ToEntity()
	if err != nil {
		f.t.Fatal(err)
	}
	resp, err := f.h.Handle(context.Background(), &handler.Request{Operation: "configure", Params: params, Context: f.hctx(callerCap)})
	if err != nil {
		f.t.Fatal(err)
	}
	var e types.ErrorData
	if resp.Status != 200 {
		_ = ecf.Decode(resp.Result.Data, &e)
	}
	return resp.Status, e.Code
}

// controllerArrives binds a controller cert the quorum signed and runs §6.3's
// arrival effect for it — the road that re-reads peer_config.
func (f *recordFixture) controllerArrives(callerCap entity.Entity) hash.Hash {
	f.t.Helper()
	ctl, _ := crypto.Generate()
	ctlID, _ := ctl.IdentityEntity()
	f.cs.Put(ctlID)
	a := makeIdentityCert(f.qID, ctlID.ContentHash, types.FunctionController, types.ModePublic)
	ent, _ := a.ToEntity()
	f.cs.Put(ent)
	f.att.Index().Add(ent.ContentHash, a)
	sig, _ := types.SignatureData{Target: ent.ContentHash, Signer: f.memberID.ContentHash, Signature: f.member.Sign(ent.ContentHash.Bytes())}.ToEntity()
	f.cs.Put(sig)
	f.li.Set(types.InvariantSignaturePath(string(f.member.PeerID()), ent.ContentHash), sig.ContentHash)
	if fails := f.h.applyCapEffects(f.hctx(callerCap), ent.ContentHash, a); len(fails) != 0 {
		f.t.Fatalf("arrival effect failed: %+v", fails)
	}
	return ctlID.ContentHash
}

func (f *recordFixture) peerConfig() types.IdentityPeerConfigData {
	f.t.Helper()
	pc, ok := loadPeerConfig(f.cs, f.li)
	if !ok {
		f.t.Fatal("peer_config is not bound")
	}
	return pc
}

func (f *recordFixture) controllerCap(controller hash.Hash) (types.CapabilityTokenData, bool) {
	h, ok := f.li.Get(localPeerToControllerCapPath(controller))
	if !ok {
		return types.CapabilityTokenData{}, false
	}
	ent, ok := f.cs.Get(h)
	if !ok {
		f.t.Fatal("controller cap is bound but does not resolve")
	}
	d, err := types.CapabilityTokenDataFromEntity(ent)
	if err != nil {
		f.t.Fatal(err)
	}
	return d, true
}

// TestConfigureControllerGrantsAreBoundedByTheCaller pins S-15 rule 1 at
// §6.0a phase 3: controller_grants beyond the caller's presented capability
// are 403 scope_exceeds_authority. And the order (B-7): the bound is phase
// 3's, so a beyond-authority configure naming no quorum is phase 1's 404
// quorum_not_found. go checked the bound before phase 1 until cut B.
func TestConfigureControllerGrantsAreBoundedByTheCaller(t *testing.T) {
	f := newRecordFixture(t)
	beyond := []types.GrantEntry{grantOn("/*/*")}
	if st, code := f.configure(f.callerCap(nil), types.IdentityConfigureRequestData{ControllerGrants: beyond}); st != 404 || code != "quorum_not_found" {
		t.Fatalf("beyond-authority configure with no quorum: %d %q, want 404 quorum_not_found (phase 1 precedes phase 3)", st, code)
	}
	if st, code := f.configure(f.callerCap(nil), types.IdentityConfigureRequestData{TrustsQuorum: f.qID, ControllerGrants: beyond}); st != 403 || code != "scope_exceeds_authority" {
		t.Fatalf("controller_grants beyond the caller's capability: %d %q, want 403 scope_exceeds_authority", st, code)
	}
	if _, ok := loadPeerConfig(f.cs, f.li); ok {
		t.Fatal("a refused configure persisted peer_config")
	}
	within := []types.GrantEntry{grantOn("system/type/*")}
	if st, code := f.configure(f.callerCap(nil), types.IdentityConfigureRequestData{TrustsQuorum: f.qID, ControllerGrants: within}); st != 200 {
		t.Fatalf("controller_grants within the caller's capability: %d %q, want 200", st, code)
	}
}

// TestConfigureRecordsTheCallersLink: §7.6 rules 1 and 2. peer_config records
// minted_under = the presented capability and its expires_at; the controller
// cap carries neither parent nor minted_under and expires no later.
func TestConfigureRecordsTheCallersLink(t *testing.T) {
	f := newRecordFixture(t)
	exp := capability.FreshnessNow() + 3_600_000
	cc := f.callerCap(&exp)
	if st, code := f.configure(cc, types.IdentityConfigureRequestData{TrustsQuorum: f.qID, ControllerGrants: []types.GrantEntry{grantOn("system/type/*")}}); st != 200 {
		t.Fatalf("configure: %d %q", st, code)
	}
	pc := f.peerConfig()
	if pc.MintedUnder == nil || *pc.MintedUnder != cc.ContentHash {
		t.Fatalf("peer_config minted_under = %v, want the caller's capability %s", pc.MintedUnder, cc.ContentHash)
	}
	if pc.ExpiresAt == nil || *pc.ExpiresAt > exp {
		t.Fatalf("peer_config expires_at = %v, want ≤ %d", pc.ExpiresAt, exp)
	}
	if _, ok := store.DurableContent(f.cs).Get(cc.ContentHash); !ok {
		t.Fatal("the caller's capability is not kept: the record's link cannot be checked later")
	}
	ctl := f.controllerArrives(cc)
	d, ok := f.controllerCap(ctl)
	if !ok {
		t.Fatal("a live record minted no controller cap at arrival")
	}
	if d.Parent != nil || d.MintedUnder != nil {
		t.Fatalf("controller cap carries parent=%v minted_under=%v, want neither", d.Parent, d.MintedUnder)
	}
	if d.ExpiresAt == nil || *d.ExpiresAt > *pc.ExpiresAt {
		t.Fatalf("controller cap expires_at = %v, want ≤ peer_config's %d", d.ExpiresAt, *pc.ExpiresAt)
	}
}

// TestADeadRecordMintsNothing: §7.6 rule 3, the security half (py
// SA-PY-119). A caller-requested configure, then the caller's token revoked,
// then an arriving controller cert: no cap is minted. Before B-7 the arrival
// road minted from the persisted controller_grants as the peer's own act, so
// the configure outlived its caller. The control arm is the same arrival with
// the token unrevoked. A record the peer wrote as its own act has no link and
// stays live.
func TestADeadRecordMintsNothing(t *testing.T) {
	for _, revoke := range []bool{false, true} {
		f := newRecordFixture(t)
		cc := f.callerCap(nil)
		if st, code := f.configure(cc, types.IdentityConfigureRequestData{TrustsQuorum: f.qID, ControllerGrants: []types.GrantEntry{grantOn("system/type/*")}}); st != 200 {
			t.Fatalf("configure: %d %q", st, code)
		}
		if revoke {
			f.li.Set(capability.RevocationPathFor(cc.ContentHash), cc.ContentHash)
		}
		ctl := f.controllerArrives(cc)
		_, minted := f.controllerCap(ctl)
		if revoke && minted {
			t.Fatal("the caller's token is revoked and an arriving controller cert was minted a cap from its record")
		}
		if !revoke && !minted {
			t.Fatal("control: an unrevoked record minted nothing at arrival")
		}
	}

	// The peer's own act: no link, so nothing to fail.
	f := newRecordFixture(t)
	w := &startupWriter{cs: f.cs, li: f.li}
	if _, err := runConfigure(context.Background(), f.cs, f.li, w, f.att, f.q, f.kp, f.local,
		types.IdentityConfigureRequestData{TrustsQuorum: f.qID}, nil); err != nil {
		t.Fatal(err)
	}
	if pc := f.peerConfig(); pc.MintedUnder != nil || pc.ExpiresAt != nil {
		t.Fatalf("the peer's own configure recorded a link: minted_under=%v expires_at=%v", pc.MintedUnder, pc.ExpiresAt)
	}
	if _, minted := f.controllerCap(f.controllerArrives(entity.Entity{})); !minted {
		t.Fatal("a record the peer wrote itself minted nothing at arrival")
	}
}
