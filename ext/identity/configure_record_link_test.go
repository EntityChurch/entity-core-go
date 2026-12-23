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
	// A committed write ends every proof at its path but the one it binds, as
	// the peer wires it (core/peer; binding-admission §25.1).
	notifying := store.NewNotifyingLocationIndex(store.NewMemoryLocationIndex(), nil, nil)
	notifying.AddCommitObserver(handler.RetentionEndObserver(f.cs))
	f.li = store.NewNamespacedIndex(notifying, string(f.kp.PeerID()))
	f.cs.Put(f.local)
	f.att = attestation.NewHandler()
	f.att.SetupStore(f.cs, f.li, f.kp.PeerID())
	f.q = quorum.NewHandler()
	f.q.SetupStore(f.cs, f.li, f.kp.PeerID())
	f.q.SetupAttestation(f.att)
	f.h = NewHandler()
	f.h.SetupAuthority(f.kp, f.local)
	f.h.SetupStore(f.cs, f.li, f.kp.PeerID())
	installOwnGrant(t, f.h)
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
	ctl, fails := f.arriveController(callerCap)
	if len(fails) != 0 {
		f.t.Fatalf("arrival effect failed: %+v", fails)
	}
	return ctl
}

// arriveController is controllerArrives answering the arrival effect's
// failures instead of failing the test on them.
func (f *recordFixture) arriveController(callerCap entity.Entity) (hash.Hash, []sideEffectFailure) {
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
	return ctlID.ContentHash, f.h.applyCapEffects(f.hctx(callerCap), ent.ContentHash, a)
}

func (f *recordFixture) peerConfig() types.IdentityPeerConfigData {
	f.t.Helper()
	pc, ok := loadPeerConfig(f.cs, f.li, f.h.selfPeer())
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
	if _, ok := loadPeerConfig(f.cs, f.li, f.h.selfPeer()); ok {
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
	w := &startupWriter{cs: f.cs, li: f.li, self: f.h.selfPeer()}
	if _, err := runConfigure(context.Background(), f.cs, f.li, f.h.selfPeer(), w, f.att, f.q, f.kp, f.local,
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

// TestRevokingTheRecordsLinkRevokesItsControllerCaps: repair set §7.6 item 4,
// ruled 2026-11-09. A caller with no expires_at configures, so the record and
// the controller cap minted from it carry none. Revoking the caller's token
// then revokes that cap (a marker at its revocation path, §6.4's cascade):
// time cannot bound it, so revocation does. Controls: a marker for some other
// token revokes nothing; a cap the record did not mint is left alone; a
// record the peer wrote as its own act has no link and is never cascaded.
func TestRevokingTheRecordsLinkRevokesItsControllerCaps(t *testing.T) {
	marker := func(f *recordFixture, token hash.Hash) {
		path := capability.RevocationPathFor(token)
		f.li.Set(path, token)
		f.h.OnTreeChange(store.TreeChangeEvent{Path: "/" + string(f.kp.PeerID()) + "/" + path, Hash: token, ChangeType: store.ChangeCreated})
	}
	revoked := func(f *recordFixture, capHash hash.Hash) bool {
		_, ok := f.li.Get(capability.RevocationPathFor(capHash))
		return ok
	}
	capAt := func(f *recordFixture, controller hash.Hash) hash.Hash {
		h, ok := f.li.Get(localPeerToControllerCapPath(controller))
		if !ok {
			t.Fatal("no controller cap is bound")
		}
		return h
	}

	f := newRecordFixture(t)
	cc := f.callerCap(nil)
	if st, code := f.configure(cc, types.IdentityConfigureRequestData{TrustsQuorum: f.qID, ControllerGrants: []types.GrantEntry{grantOn("system/type/*")}}); st != 200 {
		t.Fatalf("configure: %d %q", st, code)
	}
	if pc := f.peerConfig(); pc.ExpiresAt != nil {
		t.Fatalf("a caller with no expires_at gave peer_config one: %d", *pc.ExpiresAt)
	}
	ctl := f.controllerArrives(cc)
	capHash := capAt(f, ctl)
	if d, _ := f.controllerCap(ctl); d.ExpiresAt != nil {
		t.Fatalf("the controller cap from a record with no expires_at carries one: %d", *d.ExpiresAt)
	}
	// A cap under the same prefix that this record did not mint.
	other, _ := crypto.Generate()
	otherID, _ := other.IdentityEntity()
	foreign, _ := types.CapabilityTokenData{
		Grants:  []types.GrantEntry{grantOn("system/other/*")},
		Granter: types.SingleSigGranter(f.local.ContentHash),
		Grantee: otherID.ContentHash,
	}.ToEntity()
	f.cs.Put(foreign)
	f.li.Set(localPeerToControllerCapPath(otherID.ContentHash), foreign.ContentHash)

	unrelated, _ := types.CapabilityTokenData{Grants: []types.GrantEntry{grantOn("system/x/*")}, Granter: types.SingleSigGranter(f.local.ContentHash), Grantee: f.callerID.ContentHash, CreatedAt: 7}.ToEntity()
	marker(f, unrelated.ContentHash)
	if revoked(f, capHash) {
		t.Fatal("a marker for another token revoked the record's controller cap")
	}
	marker(f, cc.ContentHash)
	if !revoked(f, capHash) {
		t.Fatal("the caller's token is revoked and the controller cap minted from its record is not (repair set §7.6 item 4)")
	}
	if capability.CheckParentLink(capHash, f.cs, f.li) == nil {
		t.Fatal("the cascaded controller cap still checks as a valid link")
	}
	if revoked(f, foreign.ContentHash) {
		t.Fatal("the cascade revoked a cap the record did not mint")
	}

	// The peer's own act: no link, so a marker cascades nothing.
	g := newRecordFixture(t)
	w := &startupWriter{cs: g.cs, li: g.li, self: g.h.selfPeer()}
	if _, err := runConfigure(context.Background(), g.cs, g.li, g.h.selfPeer(), w, g.att, g.q, g.kp, g.local,
		types.IdentityConfigureRequestData{TrustsQuorum: g.qID}, nil); err != nil {
		t.Fatal(err)
	}
	own := capAt(g, g.controllerArrives(entity.Entity{}))
	marker(g, g.callerCap(nil).ContentHash)
	if revoked(g, own) {
		t.Fatal("a record the peer wrote itself was cascaded")
	}
}

// TestARecordBornDeadIsCapabilityExpired: repair set §7.6, ruled 2026-11-09.
// A caller-requested configure whose record would expire on arrival answers
// 403 capability_expired (core §6.2 rule 2) and writes nothing; a record
// already bound is unchanged.
func TestARecordBornDeadIsCapabilityExpired(t *testing.T) {
	f := newRecordFixture(t)
	past := capability.FreshnessNow() - 3_600_000
	req := types.IdentityConfigureRequestData{TrustsQuorum: f.qID, ControllerGrants: []types.GrantEntry{grantOn("system/type/*")}}
	if st, code := f.configure(f.callerCap(&past), req); st != 403 || code != "capability_expired" {
		t.Fatalf("configure under an expired caller capability: %d %q, want 403 capability_expired", st, code)
	}
	if _, ok := f.li.Get(identityPeerConfigPath); ok {
		t.Fatal("a configure born dead wrote peer_config")
	}
	if st, code := f.configure(f.callerCap(nil), req); st != 200 {
		t.Fatalf("control: %d %q", st, code)
	}
	before, _ := f.li.Get(identityPeerConfigPath)
	if st, code := f.configure(f.callerCap(&past), req); st != 403 || code != "capability_expired" {
		t.Fatalf("born dead over a bound record: %d %q, want 403 capability_expired", st, code)
	}
	if now, _ := f.li.Get(identityPeerConfigPath); now != before {
		t.Fatal("a configure born dead changed the bound peer_config")
	}
}

// TestIssuedRootsFor_ARootAConfiguredPeerConfigRestsOnIsNamedAndAPlantedOneIsNot:
// a withdrawal names the caller's root a configured peer_config rests on, and
// never one a planted record names: unproved, the record is absent for every
// reader (binding-admits §23.4; arch -11-o §2 item 2), storedAuthorityRoots
// included. Before 2026-12-11 storedAuthorityRoots counted any record at the
// path that carried minted_under.
// Mutation: drop the armed check in storedAuthorityRoots → the planted
// record's root is named, red.
func TestIssuedRootsFor_ARootAConfiguredPeerConfigRestsOnIsNamedAndAPlantedOneIsNot(t *testing.T) {
	f := newRecordFixture(t)
	cc := f.callerCap(nil)
	if st, code := f.configure(cc, types.IdentityConfigureRequestData{TrustsQuorum: f.qID}); st != 200 {
		t.Fatalf("configure: %d %q", st, code)
	}
	got, err := capability.IssuedRootsFor(f.cs, f.li, f.callerID.ContentHash)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != cc.ContentHash {
		t.Fatalf("named %v, want the caller's root the configured peer_config rests on (%s)", got, cc.ContentHash)
	}

	g := newRecordFixture(t)
	planted := g.callerCap(nil)
	ph := planted.ContentHash
	pc, err := types.IdentityPeerConfigData{TrustsQuorum: g.qID, MintedUnder: &ph}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []entity.Entity{planted, pc} {
		if _, err := g.cs.Put(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := g.li.Set(identityPeerConfigPath, pc.ContentHash); err != nil {
		t.Fatal(err)
	}
	got, err = capability.IssuedRootsFor(g.cs, g.li, g.callerID.ContentHash)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("named %v from a peer_config planted by tree put, want none", got)
	}
}
