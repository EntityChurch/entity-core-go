package validate

// Shared rig for the handshake-token rows: a policy entry per fresh identity,
// a token held with its supporting entities, and a harness peer the target
// dials. The rows core -F §6 owes (a mint revokes nothing; a withdrawal
// reaches every root) are in f_rows.go; this file keeps the dialer's grant
// (§4, Both ends grant by one rule) and the root-without-a-record row (-K).

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/fxamacker/cbor/v2"
	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/conformance"
	"go.entitychurch.org/entity-core-go/ext/relay"
)

const (
	rowServingDialerGrant = "serving_dialer_sends_authenticate_grant"
	rowRootNoRecord       = "handshake_token_presented_after_its_record_is_dropped_is_denied"

	// pProbePath is covered by both the wide and the narrow grant below.
	pProbePath = kProbeTarget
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
	runFRows(ctx, r, client)
	runGRows(ctx, r, client)
	runHRows(ctx, r, client)
	r.Declare(rowServingDialerGrant, "ENTITY-CORE-PROTOCOL §4, Both ends grant by one rule (0.8.3.26) — \"A serving peer that dials sends grant with at least its floor\": the target, whose policy entry for the harness identity grants tree and capability get, dials it; its authenticate carries a grant the target signed, granted to the harness identity, covering tree get. A dial with no grant FAILs, on whatever road the dial takes (arch A-25i-2)")
	r.Run(rowServingDialerGrant, func() CheckOutcome { return probeServingDialerGrant(ctx, client) })
	r.Declare(rowRootNoRecord, "ENTITY-CORE-PROTOCOL §5.5 root trust as amended by core -K (0.8.3.34; K2, K3) — a handshake token is a root its holder presents directly: live, unrevoked and in scope, it is admitted while its issuance record is held and is 403 capability_denied once the record is dropped. The root presented itself, not through a child's chain walk (arch A-25i-1). Control: the same token on the same path before the drop")
	r.Run(rowRootNoRecord, func() CheckOutcome { return probeRootPresentedAfterRecordDropped(ctx, client) })
	r.Declare(rowAuthGrant1, authGrant1Ref)
	r.Run(rowAuthGrant1, func() CheckOutcome { return probeAuthGrant1(ctx, client) })
	runRenewRows(ctx, r, client) // -M Am. 1 §9.4 (m1_renew_rows.go)
	return r.Results()
}

// pConfigure writes the exact-match policy entry for the identity whose hex
// identity hash is pattern.
func pConfigure(ctx context.Context, client *PeerClient, pattern string, grants []types.GrantEntry, ttlMs *uint64) error {
	params, err := types.CapabilityPolicyEntryData{PeerPattern: pattern, Grants: grants, TTLMs: ttlMs, Notes: "validate-peer handshake-token rows"}.ToEntity()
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

// grantCatcher is a harness relay the target dials. It records the token
// each inbound session authenticate delivers.
type grantCatcher struct {
	peer   *peer.Peer
	kp     crypto.Keypair
	ln     net.Listener
	addr   string
	id     string
	hexID  string
	mu     sync.Mutex
	auths  int
	grants []heldToken
	// conns are the sessions the harness accepted, so a row can send down
	// the session the target dialed (RENEW-DIALER-1).
	conns []*peer.Connection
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
		return WarnCheck(fmt.Sprintf("INCONCLUSIVE: %s the target dialed the harness peer (%d authenticate(s)) and delivered no grant, though its policy entry for that identity grants tree and capability get; with no token delivered at the dialing end there is nothing to drive", when, n))
	}
	return WarnCheck("INCONCLUSIVE: " + when + " the target never dialed the harness peer, so the dialing end cannot be driven here")
}

func (g *grantCatcher) close() {
	g.ln.Close()
	g.peer.Close()
}

func startGrantCatcher(kp crypto.Keypair) (*grantCatcher, error) {
	g := &grantCatcher{kp: kp}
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
			go func() {
				c := p.ServeConn(raw)
				g.mu.Lock()
				g.conns = append(g.conns, c)
				g.mu.Unlock()
			}()
		}
	}()
	return g, nil
}

// dialHarness has the target dial g and waits for a delivered grant. Two
// roads, the core one first: the conformance seam's dispatch-outbound
// (GUIDE-CONFORMANCE §7a, core §6.13(b)), a sub-dispatch to g's echo under a
// credential g minted for the target; then EXTENSION-RELAY's forward through
// g toward a destination nobody can reach. Neither's own outcome is judged;
// the dial is what this needs. Until 2026-12-09 only the relay road existed,
// so at a peer with no relay handler the rows that need a dial were
// INCONCLUSIVE everywhere (keystone -08-e G-K08e-3).
func dialHarness(ctx context.Context, client *PeerClient, g *grantCatcher, want int) error {
	return dialHarnessUntil(ctx, client, g, func() bool { return len(g.delivered()) >= want })
}

// sendDispatchOutboundToHarnessEcho asks the target's dispatch-outbound to
// send one echo to g's echo, under a credential g minted for the target
// (capEnt, its granter gID, its signature sig). The target reaches g at the
// transport profile dialHarnessUntil published. Its answer is not judged:
// the dial is what the caller needs.
func (c *PeerClient) sendDispatchOutboundToHarnessEcho(ctx context.Context, g *grantCatcher, capEnt, gID, sig entity.Entity) error {
	capRaw, err := ecf.Encode(capEnt)
	if err != nil {
		return err
	}
	granterRaw, err := ecf.Encode(gID)
	if err != nil {
		return err
	}
	sigRaw, err := ecf.Encode(sig)
	if err != nil {
		return err
	}
	valueRaw, err := ecf.Encode(map[string]interface{}{"value": "dial-harness"})
	if err != nil {
		return err
	}
	paramsRaw, err := ecf.Encode(map[string]interface{}{
		"target":                 fmt.Sprintf("entity://%s/%s", g.id, conformance.PatternEcho),
		"operation":              "echo",
		"value":                  cbor.RawMessage(valueRaw),
		"reentry_capability":     cbor.RawMessage(capRaw),
		"reentry_granters":       []cbor.RawMessage{granterRaw},
		"reentry_cap_signatures": []cbor.RawMessage{sigRaw},
	})
	if err != nil {
		return err
	}
	paramsEnt, err := entity.NewEntity("primitive/any", cbor.RawMessage(paramsRaw))
	if err != nil {
		return err
	}
	uri := fmt.Sprintf("entity://%s/%s", c.remotePeerID, conformance.PatternDispatchOutbound)
	_, _, err = c.SendExecute(ctx, uri, "dispatch", paramsEnt, nil)
	return err
}

// dialHarnessUntil is dialHarness waiting for ready instead of a count of
// delivered grants: a row that needs only the session (a dialer that may send
// no grant, RENEW-EMPTY-1) waits for its authenticate.
func dialHarnessUntil(ctx context.Context, client *PeerClient, g *grantCatcher, ready func() bool) error {
	if _, err := client.TreePut(ctx, transportProfilePath(g.hexID), tcpProfileEntityFor(g.id, g.addr)); err != nil {
		return fmt.Errorf("publish the harness peer's transport profile on the target: %w", err)
	}
	waitDelivered := func() bool {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if ready() {
				return true
			}
			time.Sleep(50 * time.Millisecond)
		}
		return false
	}
	if client.HasConformanceHandlers(ctx) {
		gID, err := g.kp.IdentityEntity()
		if err != nil {
			return err
		}
		resource := fmt.Sprintf("/%s/%s", g.id, conformance.PatternEcho)
		capEnt, _, sig, err := client.mintReentryCapBy([]string{"echo"}, func(gr map[interface{}]interface{}) {
			gr["resources"] = map[interface{}]interface{}{"include": []interface{}{resource}}
		}, g.kp, gID)
		if err != nil {
			return fmt.Errorf("mint the harness peer's credential for the target: %w", err)
		}
		for attempt := 0; attempt < 2; attempt++ {
			_ = client.sendDispatchOutboundToHarnessEcho(ctx, g, capEnt, gID, sig)
			if waitDelivered() {
				return nil
			}
		}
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
		if waitDelivered() {
			return nil
		}
	}
	return errNoDial
}

var errNoDial = fmt.Errorf("the target did not dial the harness peer with a grant")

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
// the session it was delivered on, so nothing but the dropped record can be
// why it is refused.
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
