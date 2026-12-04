package validate

// -P §5: a handshake token a fresh mint replaces is revoked, so a granter
// holds at most one live token per remote identity. Three rows, one per road
// that replaces a token:
//
//   - the responder end: a policy entry's scope changes and the next
//     authenticate mints fresh;
//   - the dialing end: the target dials us twice under a changed entry, and
//     the token it delivered the first time is what we present back;
//   - a half-life renewal: past half of ttl_ms, connect:renew and a fresh
//     handshake each mint fresh.
//
// Each presents the REPLACED token on a fresh session for a path both tokens
// cover, so the only reason left to refuse it is its revocation. The control
// is the session's own current token on the same path.

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"sync"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/relay"
)

const (
	rowPReplacedResponder = "handshake_token_replaced_by_scope_change_is_revoked"
	rowPReplacedDialer    = "handshake_token_the_dialer_replaced_is_revoked"
	rowPReplacedHalfLife  = "handshake_token_replaced_at_half_life_is_revoked"
	rowServingDialerGrant = "serving_dialer_sends_authenticate_grant"
	rowRootNoRecord       = "handshake_token_presented_after_its_record_is_dropped_is_denied"

	// pProbePath is covered by both the wide and the narrow grant below.
	pProbePath = kProbeTarget
	// pHalfLifeTTL is long enough that the replaced token is still unexpired
	// when it is presented, so expiry cannot be why it is refused.
	pHalfLifeTTL = 8_000
)

func pWideGrants() []types.GrantEntry {
	return []types.GrantEntry{
		{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}, Resources: types.CapabilityScope{Include: []string{"/*/*"}}, Operations: types.CapabilityScope{Include: []string{"get"}}},
		{Handlers: types.CapabilityScope{Include: []string{"system/capability"}}, Resources: types.CapabilityScope{Include: []string{"/*/*"}}, Operations: types.CapabilityScope{Include: []string{"get"}}},
	}
}

func pNarrowGrants() []types.GrantEntry {
	return []types.GrantEntry{
		{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}, Resources: types.CapabilityScope{Include: []string{"/*/system/type/*"}}, Operations: types.CapabilityScope{Include: []string{"get"}}},
	}
}

func runPReplacedTokenRows(ctx context.Context, client *PeerClient) []CheckResult {
	r := NewCheckRunner(catSecurity)
	r.Declare(rowPReplacedResponder, "V7 §4.2/§6.2 CAP-4 as amended by core PROPOSAL-POST-0.8.3.33-P DRAFT 2 §4, §5 — a key an exact-match entry names authenticates and keeps T1; the entry is narrowed; the next authenticate delivers T2; T1, unexpired and covering the path, presented on a fresh session is 403 capability_revoked. Control: the session's own token is admitted on the same path")
	r.Declare(rowPReplacedDialer, "V7 §4.2/§6.2 CAP-4 as amended by core PROPOSAL-POST-0.8.3.33-P DRAFT 2 §4, §5 (the dialing end) — the target dials a harness peer twice, the entry for that peer narrowed between the dials; the token the target delivered on the first dial, presented back to it on a fresh session, is 403 capability_revoked. Control: the session's own token is admitted")
	r.Declare(rowPReplacedHalfLife, "V7 §4.2/§6.2 CAP-4 as amended by core PROPOSAL-POST-0.8.3.33-P DRAFT 2 §4, §5 (half-life renewal) — past half of the entry's ttl_ms, connect:renew and a fresh authenticate each deliver a fresh token; the one each replaced, still unexpired, is 403 capability_revoked on a fresh session. Control: the session's own token is admitted")
	r.Run(rowPReplacedResponder, func() CheckOutcome { return probePReplacedByScopeChange(ctx, client) })
	r.Run(rowPReplacedDialer, func() CheckOutcome { return probePReplacedByDialer(ctx, client) })
	r.Run(rowPReplacedHalfLife, func() CheckOutcome { return probePReplacedAtHalfLife(ctx, client) })
	r.Declare(rowServingDialerGrant, "ENTITY-CORE-PROTOCOL §4, Both ends grant by one rule (0.8.3.26) — \"A serving peer that dials sends grant with at least its floor\": the target, whose policy entry for the harness identity grants tree and capability get, dials it; its authenticate carries a grant the target signed, granted to the harness identity, covering tree get. A dial with no grant FAILs, on whatever road the dial takes (arch A-25i-2)")
	r.Run(rowServingDialerGrant, func() CheckOutcome { return probeServingDialerGrant(ctx, client) })
	r.Declare(rowRootNoRecord, "ENTITY-CORE-PROTOCOL §5.5 root trust as amended by core -K (0.8.3.34; K2, K3) — a handshake token is a root its holder presents directly: live, unrevoked and in scope, it is admitted while its issuance record is held and is 403 capability_denied once the record is dropped. The root presented itself, not through a child's chain walk (arch A-25i-1). Control: the same token on the same path before the drop")
	r.Run(rowRootNoRecord, func() CheckOutcome { return probeRootPresentedAfterRecordDropped(ctx, client) })
	return r.Results()
}

// pConfigure writes the exact-match policy entry for the identity whose hex
// identity hash is pattern.
func pConfigure(ctx context.Context, client *PeerClient, pattern string, grants []types.GrantEntry, ttlMs *uint64) error {
	params, err := types.CapabilityPolicyEntryData{PeerPattern: pattern, Grants: grants, TTLMs: ttlMs, Notes: "validate-peer -P replaced token"}.ToEntity()
	if err != nil {
		return err
	}
	env, _, err := client.SendExecute(ctx, fmt.Sprintf("entity://%s/system/capability", client.remotePeerID), "configure", params,
		&types.ResourceTarget{Targets: []string{"system/capability/policy/" + pattern}})
	if err != nil {
		return err
	}
	if st := rdStatus(env); st != 200 {
		return fmt.Errorf("configure of the policy entry answered %d", st)
	}
	return nil
}

// pIdentity is a fresh keypair and its exact-match policy pattern.
func pIdentity() (crypto.Keypair, string, error) {
	kp, err := crypto.Generate()
	if err != nil {
		return crypto.Keypair{}, "", err
	}
	id, err := kp.IdentityEntity()
	if err != nil {
		return crypto.Keypair{}, "", err
	}
	return kp, hex.EncodeToString(id.ContentHash.Bytes()), nil
}

// heldToken is a token with the entities that carry its signature.
type heldToken struct {
	cap      entity.Entity
	included map[hash.Hash]entity.Entity
}

func holdToken(c *PeerClient) heldToken {
	inc := map[hash.Hash]entity.Entity{}
	for h, e := range c.AuthenticateIncluded() {
		inc[h] = entity.Entity{Type: e.Type, Data: e.Data, ContentHash: h}
	}
	return heldToken{cap: c.CapEntity(), included: inc}
}

// pPresentReplaced opens a fresh session as kp and presents old on
// pProbePath. It passes on 403 capability_revoked with the session's own
// token admitted on the same path.
func pPresentReplaced(ctx context.Context, client *PeerClient, kp crypto.Keypair, old heldToken, what string) CheckOutcome {
	z, err := connectAsKeypair(ctx, client.addr, kp)
	if err != nil {
		return FailCheck("fresh session to present the replaced token: " + err.Error())
	}
	defer z.Close()
	if z.CapEntity().ContentHash == old.cap.ContentHash {
		return FailCheck(what + ": the fresh session's authenticate handed back the replaced token, so it is still the live one for this identity")
	}
	if _, _, err := z.TreeGet(ctx, pProbePath); err != nil {
		return FailCheck("control: the session's own token is refused on " + pProbePath + ", so the row cannot discriminate: " + err.Error())
	}
	st, code, out := useUnder(ctx, z, serverTreeURI(z), pProbePath, old.cap, entity.Entity{}, old.included)
	if out != nil {
		return *out
	}
	if st != 403 || code != "capability_revoked" {
		return FailCheck(fmt.Sprintf("%s: the replaced token, unexpired and covering %s, answered %d/%q; -P §4 revokes it when the fresh one is recorded, so it is 403 capability_revoked", what, pProbePath, st, code))
	}
	return PassCheck(what + ": the replaced token is 403 capability_revoked on a fresh session, and the session's own token is admitted")
}

func probePReplacedByScopeChange(ctx context.Context, client *PeerClient) CheckOutcome {
	kp, pattern, err := pIdentity()
	if err != nil {
		return FailCheck("generate identity: " + err.Error())
	}
	if err := pConfigure(ctx, client, pattern, pWideGrants(), nil); err != nil {
		return FailCheck("configure the wide entry: " + err.Error())
	}
	z1, err := connectAsKeypair(ctx, client.addr, kp)
	if err != nil {
		return FailCheck("authenticate under the wide entry: " + err.Error())
	}
	t1 := holdToken(z1)
	z1.Close()
	if err := pConfigure(ctx, client, pattern, pNarrowGrants(), nil); err != nil {
		return FailCheck("narrow the entry: " + err.Error())
	}
	z2, err := connectAsKeypair(ctx, client.addr, kp)
	if err != nil {
		return FailCheck("authenticate under the narrowed entry: " + err.Error())
	}
	t2 := z2.CapEntity()
	z2.Close()
	if t2.ContentHash == t1.cap.ContentHash {
		return FailCheck("the authenticate after the entry was narrowed handed back T1; §4.2 reuses a token only for the same scope")
	}
	return pPresentReplaced(ctx, client, kp, t1, "scope change")
}

func probePReplacedAtHalfLife(ctx context.Context, client *PeerClient) CheckOutcome {
	type arm struct {
		name    string
		kp      crypto.Keypair
		z       *PeerClient
		t1      heldToken
		renewed bool
	}
	arms := []*arm{{name: "connect:renew"}, {name: "a fresh authenticate"}}
	for _, a := range arms {
		kp, pattern, err := pIdentity()
		if err != nil {
			return FailCheck("generate identity: " + err.Error())
		}
		if err := pConfigure(ctx, client, pattern, pWideGrants(), ptrU64(pHalfLifeTTL)); err != nil {
			return FailCheck("configure an entry with ttl_ms: " + err.Error())
		}
		z, err := connectAsKeypair(ctx, client.addr, kp)
		if err != nil {
			return FailCheck("authenticate under the entry: " + err.Error())
		}
		defer z.Close()
		a.kp, a.z, a.t1 = kp, z, holdToken(z)
	}
	// Past half the lifetime, well before the end of it.
	time.Sleep(time.Duration(pHalfLifeTTL/2+600) * time.Millisecond)

	renew, fresh := arms[0], arms[1]
	if err := renew.z.Renew(ctx); err != nil {
		return FailCheck("connect:renew past half-life: " + err.Error())
	}
	renew.renewed = renew.z.CapEntity().ContentHash != renew.t1.cap.ContentHash
	z2, err := connectAsKeypair(ctx, client.addr, fresh.kp)
	if err != nil {
		return FailCheck("authenticate past half-life: " + err.Error())
	}
	fresh.renewed = z2.CapEntity().ContentHash != fresh.t1.cap.ContentHash
	z2.Close()

	var passed []string
	for _, a := range arms {
		if !a.renewed {
			continue
		}
		out := pPresentReplaced(ctx, client, a.kp, a.t1, "half-life renewal by "+a.name)
		if out.Severity() != Pass {
			return out
		}
		passed = append(passed, a.name)
	}
	switch len(passed) {
	case 0:
		return WarnCheck("INCONCLUSIVE: past half of ttl_ms neither connect:renew nor a fresh authenticate minted a fresh token, so this implementation does not renew before expiry and §5's third row does not apply")
	case 1:
		return PassCheck(fmt.Sprintf("the token replaced by %s is 403 capability_revoked; the other road handed back the live token, which renews nothing", passed[0]))
	}
	return PassCheck("past half-life, the token replaced by connect:renew and by a fresh authenticate is each 403 capability_revoked on a fresh session; each session's own token is admitted")
}

// grantCatcher is a harness relay the target dials. It records the token
// each inbound session authenticate delivers.
type grantCatcher struct {
	peer   *peer.Peer
	ln     net.Listener
	addr   string
	id     string
	hexID  string
	mu     sync.Mutex
	auths  int
	grants []heldToken
}

func (g *grantCatcher) note(evt peer.WireEvent) {
	if evt.Direction != peer.WireInbound || evt.RootType != types.TypeExecute {
		return
	}
	var env entity.Envelope
	if ecf.Decode(evt.FrameBytes, &env) != nil {
		return
	}
	ed, err := types.ExecuteDataFromEntity(env.Root)
	if err != nil || ed.Operation != "authenticate" {
		return
	}
	g.mu.Lock()
	g.auths++
	g.mu.Unlock()
	var pe entity.Entity
	if ecf.Decode(ed.Params, &pe) != nil {
		return
	}
	var sa types.SessionAuthenticateData
	if ecf.Decode(pe.Data, &sa) != nil || sa.Grant == nil || sa.Grant.Token.IsZero() {
		return
	}
	tok, ok := env.Included[sa.Grant.Token]
	if !ok {
		return
	}
	inc := make(map[hash.Hash]entity.Entity, len(env.Included))
	for h, e := range env.Included {
		inc[h] = entity.Entity{Type: e.Type, Data: append([]byte(nil), e.Data...), ContentHash: h}
	}
	g.mu.Lock()
	g.grants = append(g.grants, heldToken{cap: entity.Entity{Type: tok.Type, Data: append([]byte(nil), tok.Data...), ContentHash: sa.Grant.Token}, included: inc})
	g.mu.Unlock()
}

func (g *grantCatcher) delivered() []heldToken {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]heldToken(nil), g.grants...)
}

func (g *grantCatcher) authenticates() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.auths
}

// noDial says which of the two it was: no dial at all, or a dial whose
// authenticate delivered no grant (S-4: a dialer whose assembly is empty
// sends none).
func (g *grantCatcher) noDial(when string) CheckOutcome {
	if n := g.authenticates(); n > 0 {
		return WarnCheck(fmt.Sprintf("INCONCLUSIVE: %s the target dialed the harness peer (%d authenticate(s)) and delivered no grant, though its policy entry for that identity grants tree and capability get; with no token delivered at the dialing end there is nothing for -P to replace", when, n))
	}
	return WarnCheck("INCONCLUSIVE: " + when + " the target never dialed the harness peer, so the dialing end cannot be driven here")
}

func (g *grantCatcher) close() {
	g.ln.Close()
	g.peer.Close()
}

func startGrantCatcher(kp crypto.Keypair) (*grantCatcher, error) {
	g := &grantCatcher{}
	rh := relay.NewHandler()
	p, err := peer.New(
		peer.WithIdentity(kp),
		peer.WithWireHook("p-grant-catcher", g.note),
		peer.WithHandler(relay.HandlerPattern, rh),
		peer.WithSession(SessionMode),
	)
	if err != nil {
		return nil, fmt.Errorf("construct the harness peer: %w", err)
	}
	rh.SetupStore(string(p.PeerID()))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		p.Close()
		return nil, fmt.Errorf("harness peer listen: %w", err)
	}
	h, err := types.ComputePeerIdentityHashFromPeerID(p.PeerID())
	if err != nil {
		ln.Close()
		p.Close()
		return nil, err
	}
	g.peer, g.ln = p, ln
	g.addr, g.id, g.hexID = ln.Addr().String(), string(p.PeerID()), types.PeerIdentityHashHex(h)
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go p.ServeConn(raw)
		}
	}()
	return g, nil
}

// dialHarness has the target dial g by forwarding through it toward a
// destination nobody can reach, and waits for a delivered grant. The forward's
// own outcome is not judged; the dial is what this needs.
func dialHarness(ctx context.Context, client *PeerClient, g *grantCatcher, want int) error {
	if _, err := client.TreePut(ctx, transportProfilePath(g.hexID), tcpProfileEntityFor(g.id, g.addr)); err != nil {
		return fmt.Errorf("publish the harness peer's transport profile on the target: %w", err)
	}
	for attempt := 0; attempt < 3; attempt++ {
		dest, err := crypto.Generate()
		if err != nil {
			return err
		}
		inner, err := makeRelayInnerEnvelope(fmt.Sprintf("p-dialer-%d", time.Now().UnixNano()))
		if err != nil {
			return err
		}
		destID := string(dest.PeerID())
		params, err := types.ForwardRequestData{
			Destination: destID, Route: []string{g.id, destID}, NextHop: g.id,
			TTLHops: 4, EnvelopeInner: inner.ContentHash,
		}.ToEntity()
		if err != nil {
			return err
		}
		_, _, _ = relayExecute(ctx, client, relay.OpForward, params, map[hash.Hash]entity.Entity{inner.ContentHash: inner})
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if len(g.delivered()) >= want {
				return nil
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	return errNoDial
}

var errNoDial = fmt.Errorf("the target did not dial the harness peer with a grant")

func probePReplacedByDialer(ctx context.Context, client *PeerClient) CheckOutcome {
	if !client.GrantsAllow("system/peer/transport/*") {
		return SkipCheck("connection grants do not allow writes under system/peer/transport/* — run with -identity framework-admin")
	}
	kp, err := crypto.Generate()
	if err != nil {
		return FailCheck("generate the harness identity: " + err.Error())
	}
	id, err := kp.IdentityEntity()
	if err != nil {
		return FailCheck("harness identity: " + err.Error())
	}
	pattern := hex.EncodeToString(id.ContentHash.Bytes())
	if err := pConfigure(ctx, client, pattern, pWideGrants(), nil); err != nil {
		return FailCheck("configure the wide entry for the harness peer: " + err.Error())
	}
	g1, err := startGrantCatcher(kp)
	if err != nil {
		return FailCheck(err.Error())
	}
	if err := dialHarness(ctx, client, g1, 1); err != nil {
		g1.close()
		if err == errNoDial {
			return g1.noDial("on the first forward")
		}
		return FailCheck(err.Error())
	}
	t1 := g1.delivered()[0]
	// End the first session so the next forward dials again, at a new
	// address under the same key.
	g1.close()
	if err := pConfigure(ctx, client, pattern, pNarrowGrants(), nil); err != nil {
		return FailCheck("narrow the entry for the harness peer: " + err.Error())
	}
	time.Sleep(300 * time.Millisecond)
	g2, err := startGrantCatcher(kp)
	if err != nil {
		return FailCheck(err.Error())
	}
	defer g2.close()
	if err := dialHarness(ctx, client, g2, 1); err != nil {
		if err == errNoDial {
			return g2.noDial("after the first session ended,")
		}
		return FailCheck(err.Error())
	}
	t2 := g2.delivered()[0]
	if t2.cap.ContentHash == t1.cap.ContentHash {
		return FailCheck("the target's second dial, after the entry was narrowed, delivered T1 again; §4.2 reuses a token only for the same scope")
	}
	return pPresentReplaced(ctx, client, kp, t1, "dialing end")
}

// probeServingDialerGrant is A-25i-2: the target dials the harness under an
// entry that grants it more than nothing, so core §4 has it send a grant.
func probeServingDialerGrant(ctx context.Context, client *PeerClient) CheckOutcome {
	if !client.GrantsAllow("system/peer/transport/*") {
		return SkipCheck("connection grants do not allow writes under system/peer/transport/* — run with -identity framework-admin")
	}
	kp, pattern, err := pIdentity()
	if err != nil {
		return FailCheck("generate the harness identity: " + err.Error())
	}
	id, err := kp.IdentityEntity()
	if err != nil {
		return FailCheck("harness identity: " + err.Error())
	}
	if err := pConfigure(ctx, client, pattern, pWideGrants(), nil); err != nil {
		return FailCheck("configure the entry for the harness peer: " + err.Error())
	}
	g, err := startGrantCatcher(kp)
	if err != nil {
		return FailCheck(err.Error())
	}
	defer g.close()
	if err := dialHarness(ctx, client, g, 1); err != nil {
		if err != errNoDial {
			return FailCheck(err.Error())
		}
		if n := g.authenticates(); n > 0 {
			return FailCheck(fmt.Sprintf("the target dialed the harness peer (%d authenticate(s)) and sent no grant, though its policy entry for that identity grants tree and capability get; core §4: a serving peer that dials sends grant", n))
		}
		return WarnCheck("INCONCLUSIVE: the target never dialed the harness peer, so a dialer's grant cannot be driven here")
	}
	tok := g.delivered()[0]
	target := client.RemotePeerID()
	// MintedFor reads the grantee's identity too; the harness holds its own.
	tok.included[id.ContentHash] = id
	if !capability.MintedFor(tok.cap, tok.included, target, id.ContentHash) {
		return FailCheck("the authenticate's grant is not a capability the target signed and granted to the identity it dialed")
	}
	cd, err := types.CapabilityTokenDataFromEntity(tok.cap)
	if err != nil {
		return FailCheck("decode the grant: " + err.Error())
	}
	probe := types.ExecuteData{Operation: "get", Resource: &types.ResourceTarget{Targets: []string{"/" + string(target) + "/" + pProbePath}}}
	if !capability.CheckPermission(probe, cd, "system/tree", target, target) {
		return FailCheck("the authenticate's grant does not cover tree get on " + pProbePath + ", which the target's entry for the dialed identity grants")
	}
	return PassCheck("the target's authenticate carried a grant it signed for the identity it dialed, covering its entry's tree get")
}

// probeRootPresentedAfterRecordDropped is A-25i-1. The token is presented on
// the session it was delivered on: a fresh authenticate would mint anew and
// revoke it (-P), which is a different refusal.
func probeRootPresentedAfterRecordDropped(ctx context.Context, client *PeerClient) CheckOutcome {
	kp, pattern, err := pIdentity()
	if err != nil {
		return FailCheck("generate identity: " + err.Error())
	}
	if err := pConfigure(ctx, client, pattern, pWideGrants(), nil); err != nil {
		return FailCheck("configure the entry: " + err.Error())
	}
	z, err := connectAsKeypair(ctx, client.addr, kp)
	if err != nil {
		return FailCheck("authenticate under the entry: " + err.Error())
	}
	defer z.Close()
	t := holdToken(z)
	st, code, out := useUnder(ctx, z, serverTreeURI(z), pProbePath, t.cap, entity.Entity{}, t.included)
	if out != nil {
		return *out
	}
	if st < 200 || st >= 300 {
		return FailCheck(fmt.Sprintf("control: the handshake token, record held, answered %d %q on %s", st, code, pProbePath))
	}
	recPath := capability.IssuancePathFor(t.cap.ContentHash)
	rst, err := client.recordWriter().TreeRemove(ctx, recPath)
	switch {
	case err != nil:
		return FailCheck("drop the issuance record: " + err.Error())
	case rst == 404:
		return FailCheck(fmt.Sprintf("no issuance record at %s (404): the peer did not record the handshake token it minted (core -K K3)", recPath))
	case rst < 200 || rst >= 300:
		return FailCheck(fmt.Sprintf("dropping the issuance record at %s under the owner's authority answered %d", recPath, rst))
	}
	st, code, out = useUnder(ctx, z, serverTreeURI(z), pProbePath, t.cap, entity.Entity{}, t.included)
	if out != nil {
		return *out
	}
	if st == 403 && code == "capability_denied" {
		return PassCheck("the handshake token, admitted with its record held, is 403 capability_denied presented directly once the record is dropped")
	}
	return FailCheck(fmt.Sprintf("the handshake token, live and unrevoked, presented directly after its issuance record was dropped answered %d %q; want 403 capability_denied (core -K K2: a root with no record is not trusted)", st, code))
}
