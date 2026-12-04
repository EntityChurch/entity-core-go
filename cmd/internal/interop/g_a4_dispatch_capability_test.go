package interop

import (
	"context"
	"encoding/hex"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/cmd/internal/validate"
	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/continuation"
	"go.entitychurch.org/entity-core-go/ext/inbox"

	"github.com/fxamacker/cbor/v2"
)

// G-A4 (go AUDIT-2026-11-06-a §2). A continuation's dispatch_capability is
// stored authority: accepted at install, wielded at every later advance.
// EXTENSION-CONTINUATION §3.6 step 5 and §4.2 put its verification in the
// dispatch layer — standard verify_request (ENTITY-CORE-PROTOCOL §5.2): every
// link's signature, a root this peer recognizes, validity, revocation — and
// §4.3 says an expired token cannot dispatch.
//
// Driven over the wire against an in-process listening peer, because that is
// the only entry where an install keeps the signatures it carries (KeepChain
// keeps what the wire entry verified as carried; an in-process
// DispatchLocalExecute carries none). The installer is an ordinary connected
// client whose connection grant is system/continuation install + advance.

// gA4Sink counts how often it is reached. It declares no scope, so only a
// presented capability can authorize reaching it.
type gA4Sink struct{ hits atomic.Int64 }

func (s *gA4Sink) Name() string { return "secret-sink" }
func (s *gA4Sink) Manifest() types.HandlerManifestData {
	return types.HandlerManifestData{
		Pattern:    "app/secret-sink",
		Name:       "secret-sink",
		Operations: map[string]types.HandlerOperationSpec{"touch": {}},
	}
}
func (s *gA4Sink) RegisterTypes(*types.TypeRegistry) {}
func (s *gA4Sink) Handle(context.Context, *handler.Request) (*handler.Response, error) {
	s.hits.Add(1)
	raw, _ := ecf.Encode(map[string]bool{"touched": true})
	res, _ := entity.NewEntity("primitive/any", cbor.RawMessage(raw))
	return &handler.Response{Status: 200, Result: res}, nil
}

type gA4Env struct {
	t      *testing.T
	p      *peer.Peer
	sink   *gA4Sink
	client *validate.PeerClient
	// deliverTo, when set, is the deliver_to of every continuation install builds.
	deliverTo *types.DeliverySpec
}

func continuationGrant() types.GrantEntry {
	return types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/continuation"}},
		Resources:  types.CapabilityScope{Include: []string{"system/continuation/*"}},
		Operations: types.CapabilityScope{Include: []string{"install", "advance"}},
	}
}

func sinkGrantEntry() types.GrantEntry {
	return types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"app/secret-sink"}},
		Resources:  types.CapabilityScope{Include: []string{"app/secret-sink/*"}},
		Operations: types.CapabilityScope{Include: []string{"touch"}},
	}
}

// sinkGrantFor is sinkGrantEntry for a link the INSTALLER grants: a cap's
// resource patterns canonicalize against its own granter's namespace (§PR-8),
// so a link the installer grants names this peer's namespace absolutely.
func (e *gA4Env) sinkGrantFor() types.GrantEntry {
	g := sinkGrantEntry()
	g.Resources.Include = []string{"/" + string(e.client.RemotePeerID()) + "/app/secret-sink/*"}
	return g
}

// newGA4Env starts the peer. holdsSink adds the sink to the installer's
// connection grant — the legitimate-authority envs (control, expiry,
// revocation); the forged envs do not hold it.
func newGA4Env(t *testing.T, holdsSink bool, extra ...types.GrantEntry) *gA4Env {
	t.Helper()
	kp, _ := crypto.Generate()
	sink := &gA4Sink{}
	grants := append([]types.GrantEntry{continuationGrant()}, extra...)
	if holdsSink {
		grants = append(grants, sinkGrantEntry())
	}
	p, err := peer.New(
		peer.WithIdentity(kp),
		peer.WithListenAddr("127.0.0.1:0"),
		peer.WithConnectionGrants(grants),
		peer.WithHandler("system/continuation", continuation.NewHandler()),
		peer.WithHandler("app/secret-sink", sink),
		peer.WithHandler("system/inbox", inbox.NewHandler()),
	)
	if err != nil {
		t.Fatal(err)
	}
	lctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	go func() { _ = p.ListenReady(lctx, ready) }()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("listener not ready")
	}
	client, err := validate.NewPeerClient(p.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cctx, ccancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer ccancel()
	if err := client.Connect(cctx); err != nil {
		t.Fatal(err)
	}
	client.PerformHandshake(cctx)
	if !client.Connected() {
		t.Fatal("handshake failed")
	}
	t.Cleanup(func() { client.Close(); cancel(); _ = p.Close() })
	return &gA4Env{t: t, p: p, sink: sink, client: client}
}

// mint builds a capability granted by the installer to this peer (the
// dispatcher, §4.2 (iii)); sign=false leaves it unsigned.
func (e *gA4Env) mint(parent *hash.Hash, grants []types.GrantEntry, expiresAt *uint64, grantee hash.Hash, sign bool) (entity.Entity, entity.Entity) {
	e.t.Helper()
	id := e.client.IdentityEntity()
	capEnt, err := types.CapabilityTokenData{
		Grants:    grants,
		Granter:   types.SingleSigGranter(id.ContentHash),
		Grantee:   grantee,
		Parent:    parent,
		CreatedAt: capability.FreshnessNow() - 1000,
		ExpiresAt: expiresAt,
	}.ToEntity()
	if err != nil {
		e.t.Fatal(err)
	}
	if !sign {
		return capEnt, entity.Entity{}
	}
	sig, err := types.SignatureData{
		Target: capEnt.ContentHash, Signer: id.ContentHash,
		Signature: e.client.Keypair().Sign(capEnt.ContentHash.Bytes()),
	}.ToEntity()
	if err != nil {
		e.t.Fatal(err)
	}
	return capEnt, sig
}

func (e *gA4Env) peerIdentity() hash.Hash { return e.client.RemotePeerIdentityHash() }

// legitLeaf re-attenuates the installer's connection grant to the sink and
// grants it to this peer: rooted at this peer, installer in-chain, signed.
func (e *gA4Env) legitLeaf(expiresAt *uint64) (entity.Entity, []entity.Entity) {
	conn := e.client.CapEntity().ContentHash
	leaf, sig := e.mint(&conn, []types.GrantEntry{e.sinkGrantFor()}, expiresAt, e.peerIdentity(), true)
	return leaf, []entity.Entity{leaf, sig}
}

func (e *gA4Env) install(path string, dispatchCap entity.Entity, carried []entity.Entity, extract bool) (uint, string) {
	e.t.Helper()
	cd := types.ContinuationData{
		Target:             "app/secret-sink",
		Operation:          "touch",
		Resource:           &types.ResourceTarget{Targets: []string{"app/secret-sink/x"}},
		DispatchCapability: dispatchCap.ContentHash,
	}
	cd.DeliverTo = e.deliverTo
	if extract {
		// The target is read from the advance's result (advance sends
		// t = app/secret-sink), so it is not fixed at install and install
		// leaves its verification to the advance.
		cd.ResultTransform = &types.ContinuationTransformData{TargetExtract: "t"}
	}
	cont, err := cd.ToEntity()
	if err != nil {
		e.t.Fatal(err)
	}
	extras := map[hash.Hash]entity.Entity{}
	for h, x := range e.client.AuthenticateIncluded() {
		extras[h] = x
	}
	conn := e.client.CapEntity()
	extras[conn.ContentHash] = conn
	id := e.client.IdentityEntity()
	extras[id.ContentHash] = id
	for _, c := range carried {
		if c.Type != "" {
			extras[c.ContentHash] = c
		}
	}
	env, _, err := e.client.SendInstall(context.Background(), path, cont, extras)
	if err != nil {
		e.t.Fatalf("install: %v", err)
	}
	return statusCode(e.t, env)
}

func (e *gA4Env) advance(path string) (uint, string) {
	e.t.Helper()
	raw, _ := ecf.Encode(map[string]string{"v": "x", "t": "app/secret-sink"})
	st := uint(200)
	env, _, err := e.client.SendAdvance(context.Background(), path, cbor.RawMessage(raw), &st)
	if err != nil {
		e.t.Fatalf("advance: %v", err)
	}
	return statusCode(e.t, env)
}

func statusCode(t *testing.T, env entity.Envelope) (uint, string) {
	t.Helper()
	rd, err := types.ExecuteResponseDataFromEntity(env.Root)
	if err != nil {
		t.Fatal(err)
	}
	var errEnt entity.Entity
	if ecf.Decode(rd.Result, &errEnt) == nil {
		if d, err := types.ErrorDataFromEntity(errEnt); err == nil {
			return rd.Status, d.Code
		}
	}
	return rd.Status, ""
}

// TestGA4_ControlLegitChainReachesSink is the positive control every refusal
// below is measured against: a conformant chain — this peer's connection
// grant, re-attenuated and signed by the installer, granted to this peer —
// installs and its advance reaches the sink.
func TestGA4_ControlLegitChainReachesSink(t *testing.T) {
	e := newGA4Env(t, true)
	leaf, carried := e.legitLeaf(nil)
	path := "system/continuation/ga4-control"
	if s, c := e.install(path, leaf, carried, false); s != 200 {
		t.Fatalf("control install: %d %s", s, c)
	}
	s, c := e.advance(path)
	if e.sink.hits.Load() != 1 {
		t.Fatalf("control: the conformant dispatch_capability did not reach the sink (advance %d %s, hits %d); a refusal below would be the harness, not the rule",
			s, c, e.sink.hits.Load())
	}
}

// TestGA4_ForgedDispatchCapabilityNeverDispatches: the installer holds no
// grant on app/secret-sink. It authors a /*/* capability itself — rooted at
// itself, not at this peer — unsigned, or signed by its own key. It appears
// as a granter, so §3.1a's in-chain check passes; nothing this peer conferred
// stands behind it. With the target fixed at install and local, install
// refuses it (403); with the target resolved at advance (target_extract),
// install cannot know whose chain it is and binds it, and the dispatch layer
// refuses it at every advance — the arm that holds the dispatch check alone.
func TestGA4_ForgedDispatchCapabilityNeverDispatches(t *testing.T) {
	wide := []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"*"}},
		Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
	}}
	for _, tc := range []struct {
		name    string
		sign    bool
		extract bool
	}{
		{"unsigned_static", false, false}, {"self_signed_static", true, false},
		{"unsigned_extracted", false, true}, {"self_signed_extracted", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newGA4Env(t, false)
			if !tc.sign {
				// An unsigned link keeps no signature, so install stores no
				// identity for its granter, and the dispatch's granter lookup
				// would refuse it for that reason alone. Hold the installer's
				// identity first (any earlier keep of one of its signatures
				// stores it), so this arm reaches the signature check.
				if _, err := e.p.Store().Put(e.client.IdentityEntity()); err != nil {
					t.Fatal(err)
				}
			}
			forged, sig := e.mint(nil, wide, nil, e.peerIdentity(), tc.sign)
			path := "system/continuation/ga4-forged-" + tc.name
			is, ic := e.install(path, forged, []entity.Entity{forged, sig}, tc.extract)
			as, ac := e.advance(path)
			if hits := e.sink.hits.Load(); hits != 0 {
				t.Fatalf("G-A4 (%s): a dispatch_capability rooted at the installer reached app/secret-sink, which the installer holds no grant for, %d time(s) — install %d %q, advance %d %q (§3.6 step 5, §4.2, core §5.2)",
					tc.name, hits, is, ic, as, ac)
			}
			if !tc.extract && is != 403 {
				t.Fatalf("%s: install bound a forged chain whose target is this peer's and fixed at install (%d %q); want 403 — it can never verify here",
					tc.name, is, ic)
			}
			if tc.extract && is != 200 {
				t.Fatalf("%s: install %d %q — the dispatch-time arm needs the continuation bound, or it measures nothing", tc.name, is, ic)
			}
			// The refusal itself, not only its absence of effect (rust
			// ROUTING-2026-11-07-a §3.1). This handler's own grant is /*/*, so
			// a seat that read an unverified stored capability as "no
			// principal" would run the dispatch on the handler's behalf and
			// reach the sink. A refused forward dispatch with no on_error is
			// recorded, not returned (§3.10.5): its marker's {reason} is the
			// refusal's code.
			if tc.extract {
				lost := e.p.LocationIndex().List("/" + string(e.client.RemotePeerID()) + "/system/runtime/chain-errors/lost/")
				refused := false
				for _, b := range lost {
					if strings.Contains(b.Path, "/capability_denied/") {
						refused = true
					}
				}
				if !refused {
					t.Fatalf("%s: advance %d %q left no lost-error marker with reason capability_denied (%d markers) — the stored capability was not REFUSED (§3.6 step 5)", tc.name, as, ac, len(lost))
				}
			}
		})
	}
}

// TestGA4_ExpiredDispatchCapabilityStopsDispatching: §4.3 "if the token
// expires, the continuation cannot dispatch and advancement fails." Valid at
// install; the clock passes its end before the advance. Two arms: the leaf
// expires, and an ANCESTOR expires under a leaf that states no end (validity
// is every link's — core §5.6, S-8). The second chain is itself a §5.6
// widening, which install refuses for a fixed local target, so that arm
// resolves its target at advance: what it measures is the dispatch check.
func TestGA4_ExpiredDispatchCapabilityStopsDispatching(t *testing.T) {
	for _, tc := range []struct {
		name    string
		midLink bool
	}{{"leaf_expired", false}, {"ancestor_expired_leaf_unbounded", true}} {
		t.Run(tc.name, func(t *testing.T) {
			e := newGA4Env(t, true)
			exp := capability.FreshnessNow() + 60_000
			var leaf entity.Entity
			var carried []entity.Entity
			if tc.midLink {
				conn := e.client.CapEntity().ContentHash
				self := e.client.IdentityEntity().ContentHash
				mid, midSig := e.mint(&conn, []types.GrantEntry{e.sinkGrantFor()}, &exp, self, true)
				mh := mid.ContentHash
				l, lSig := e.mint(&mh, []types.GrantEntry{e.sinkGrantFor()}, nil, e.peerIdentity(), true)
				leaf, carried = l, []entity.Entity{mid, midSig, l, lSig}
			} else {
				leaf, carried = e.legitLeaf(&exp)
			}
			path := "system/continuation/ga4-" + tc.name
			if s, c := e.install(path, leaf, carried, tc.midLink); s != 200 {
				t.Fatalf("install (valid at install time): %d %s", s, c)
			}
			restore := capability.SetFreshnessClock(func() uint64 { return exp + 10*60_000 })
			defer restore()
			as, ac := e.advance(path)
			if hits := e.sink.hits.Load(); hits != 0 {
				t.Fatalf("G-A4 (%s): an expired dispatch_capability chain reached app/secret-sink %d time(s), advance %d %q (§4.3)",
					tc.name, hits, as, ac)
			}
		})
	}
}

// TestGA4_RevokedDispatchCapabilityStopsDispatching: §3.6 step 5 — "if the
// stored dispatch_capability has been revoked since the continuation was
// created, the dispatched EXECUTE is refused." The leaf is revoked after
// install by a marker at its hash (core §5.1, the marker is the authority).
func TestGA4_RevokedDispatchCapabilityStopsDispatching(t *testing.T) {
	e := newGA4Env(t, true)
	leaf, carried := e.legitLeaf(nil)
	path := "system/continuation/ga4-revoked"
	if s, c := e.install(path, leaf, carried, false); s != 200 {
		t.Fatalf("install: %d %s", s, c)
	}
	marker, _ := entity.NewEntity("primitive/any", cbor.RawMessage{0xf6})
	mh, _ := e.p.Store().Put(marker)
	if err := e.p.LocationIndex().Set(capability.RevocationsRoot+"/"+hex.EncodeToString(leaf.ContentHash.Bytes()), mh); err != nil {
		t.Fatal(err)
	}
	if !capability.IsRevoked(leaf, capability.RevocationContext{ContentStore: e.p.Store(), LocationIndex: e.p.LocationIndex()}) {
		t.Fatal("harness: the marker did not revoke the leaf")
	}
	as, ac := e.advance(path)
	if hits := e.sink.hits.Load(); hits != 0 {
		t.Fatalf("G-A4 (revoked): a revoked dispatch_capability reached app/secret-sink %d time(s), advance %d %q (§3.6 step 5)",
			hits, as, ac)
	}
}

// TestGA5_DeliverToBeyondTheInstallerIsRefused (go AUDIT-2026-11-06-a §2
// G-A5, the scope half). EXTENSION-CONTINUATION §3.6a v1.27: the result
// deliver_token "is attenuated from the installer's presented capability
// (ENTITY-CORE-PROTOCOL §6.2 Mints at a caller's request): a deliver_to
// beyond the installer's authority is refused, 403 scope_exceeds_authority".
// This peer roots that token itself and grants a delivery into its own inbox,
// and the inbox advances whatever continuation is bound where it receives —
// so a deliver_to the installer could not itself `receive` into is an
// installer steering this peer's authority into a path it holds none on.
//
// The installer below holds receive on system/inbox/mine/* only. The control
// delivers there and lands; one arm names system/inbox/victim, another the
// pattern system/inbox/mine/* itself.
func TestGA5_DeliverToBeyondTheInstallerIsRefused(t *testing.T) {
	mine := types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/inbox"}},
		Resources:  types.CapabilityScope{Include: []string{"system/inbox/mine/*"}},
		Operations: types.CapabilityScope{Include: []string{"receive"}},
	}
	for _, tc := range []struct {
		name    string
		inbox   string
		control bool
	}{
		{"control_own_inbox", "system/inbox/mine/results", true},
		{"foreign_inbox", "system/inbox/victim", false},
		// §3.6a scope [MUST]: one path. A `*` inside the installer's own grant
		// would mint a pattern-wide token (B-9, py ROUTING-2026-11-07-b §4).
		{"patterned_inbox", "system/inbox/mine/*", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newGA4Env(t, true, mine)
			local := string(e.client.RemotePeerID())
			e.deliverTo = &types.DeliverySpec{URI: "entity://" + local + "/" + tc.inbox, Operation: "receive"}
			leaf, carried := e.legitLeaf(nil)
			path := "system/continuation/ga5-" + tc.name
			is, ic := e.install(path, leaf, carried, false)
			if is == 200 {
				e.advance(path)
			}
			landed := false
			deadline := time.Now().Add(2 * time.Second)
			for is == 200 && time.Now().Before(deadline) && !landed {
				if len(e.p.LocationIndex().List("/"+local+"/"+tc.inbox+"/")) > 0 {
					landed = true
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			if tc.control {
				if is != 200 || !landed || e.sink.hits.Load() != 1 {
					t.Fatalf("control: install %d %q, sink hits %d, delivery landed=%v — the harness, not the rule, would explain the refusal below",
						is, ic, e.sink.hits.Load(), landed)
				}
				return
			}
			if landed {
				t.Fatalf("G-A5: an installer with receive on system/inbox/mine/* only had this peer mint a deliver_token for %s and deliver into it (install %d %q) — §3.6a: a deliver_to beyond the installer's authority is refused",
					tc.inbox, is, ic)
			}
			if is != 403 || ic != "scope_exceeds_authority" {
				t.Fatalf("install %d %q, want 403 scope_exceeds_authority (§3.6a)", is, ic)
			}
		})
	}
}

// TestG25q4_ArmersOwnTokenLandsAtALocalTarget is arch A-25k-1 (core §6.8
// row 1; -H DRAFT 7 Amendment 1): at a local target a dispatch_capability
// naming its armer is the armer's standing capability and lands. dc43a957
// refused it, reading CONTINUATION §4.2 (iii)'s remote-target rule as
// general; this pins the revert. The third-party case is the wire row
// continuations.dispatch_capability_third_party_grantee_never_dispatches.
func TestG25q4_ArmersOwnTokenLandsAtALocalTarget(t *testing.T) {
	e := newGA4Env(t, true)
	conn := e.client.CapEntity().ContentHash
	leaf, sig := e.mint(&conn, []types.GrantEntry{e.sinkGrantFor()}, nil, e.client.IdentityEntity().ContentHash, true)
	path := "system/continuation/g25q4-own"
	is, ic := e.install(path, leaf, []entity.Entity{leaf, sig}, false)
	as, ac := e.advance(path)
	if e.sink.hits.Load() != 1 {
		t.Fatalf("the armer's own token at a local target did not land (install %d %q, advance %d %q); core §6.8 row 1 admits it", is, ic, as, ac)
	}
}
