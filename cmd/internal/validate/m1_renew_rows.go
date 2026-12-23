package validate

import (
	"bytes"
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

const (
	rowRenewDialer1 = "renew_served_by_the_dialing_end"
	rowRenewEmpty1  = "renew_of_an_empty_assembly_is_an_empty_grant"

	renewDialer1Ref = "ENTITY-CORE-PROTOCOL §4.4 as amended by core PROPOSAL-POST-0.8.4-M Am. 1 section 9.4 and its row RENEW-DIALER-1 (section 9.7; no longer held), with Am. 2 section 10.5 (R-M6) — after AUTH-GRANT-1, the harness sends connect:renew down the session the target dialed → 200, a system/capability/grant whose token, the granter's system/peer and a signature by it over the token are in the response's included and verify, granted by the target to the harness identity. Control: past §4.10(h) → 429 rate_limited (at the dialing end the per-source limb's source is the session's peer); the peer's bound is its own (§4.10's finite, declared), so a control that does not fire within the bound the harness drives is INCONCLUSIVE, never a pass (Am. 2 section 10.5)"
	// renewEmptyNotApplicableMarker is the phrase RENEW-EMPTY-1 stamps where
	// section 9.7 rules it not applicable; result.go's isNotApplicable keys on it.
	renewEmptyNotApplicableMarker = "not-applicable: RENEW-EMPTY-1's state is unreachable at this target (-M Am. 1 section 9.7; Am. 2 section 10.5: CONFORMANCE-SUITE §5's class, out of the figure)"

	renewEmpty1Ref = "ENTITY-CORE-PROTOCOL §4.4 as amended by core PROPOSAL-POST-0.8.4-M Am. 1 section 9.4 and its row RENEW-EMPTY-1 (section 9.7) — the harness sends connect:renew to a dialing peer whose floor and policy give the harness nothing → 200, a grant whose token's grants is [], verifiable from the response's included; never a refusal, never no grant. Control: the peer's policy entry for the harness grants one path → renew returns a grant carrying that entry. A target whose floor gives the harness something cannot be put in the state: not applicable, with that condition named, not a pass and not counted in the figure (Am. 2 section 10.5, R-M7: the class ENTITY-CORE-CONFORMANCE-SUITE §5 states for a conditional handler; its general form is -D's to state)"
)

// runRenewRows is -M Amendment 1 section 9.4's two rows at the dialing end (section 9.7),
// as Amendment 2 section 10.5 restates them: the harness renews down the session
// the target dialed.
func runRenewRows(ctx context.Context, r *CheckRunner, client *PeerClient) {
	r.Declare(rowRenewDialer1, renewDialer1Ref)
	r.Run(rowRenewDialer1, func() CheckOutcome { return probeRenewDialer1(ctx, client) })
	r.Declare(rowRenewEmpty1, renewEmpty1Ref)
	r.Run(rowRenewEmpty1, func() CheckOutcome { return probeRenewEmpty1(ctx, client) })
}

// acceptedFrom is the session the harness accepted from pid, once it is
// established; nil if none is within the bound.
func (g *grantCatcher) acceptedFrom(pid string) *peer.Connection {
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		g.mu.Lock()
		for i := len(g.conns) - 1; i >= 0; i-- {
			c := g.conns[i]
			if cs := c.ConnState(); cs != nil && cs.Completed && string(cs.RemotePeerID) == pid && !c.IsClosed() {
				g.mu.Unlock()
				return c
			}
		}
		g.mu.Unlock()
		time.Sleep(25 * time.Millisecond)
	}
	return nil
}

// renewDelivers reads a renew answer as §4.4's response bullet has it: the
// token the grant names, the granter's system/peer deriving to target and a
// signature by it over the token that verifies, all in the response's
// included, and the token granted by it to grantee. why is "" when it holds.
func renewDelivers(resp entity.Envelope, target string, grantee entity.Entity) (tok entity.Entity, cd types.CapabilityTokenData, why string) {
	st, code, rd, err := extractStatusAndCode(resp)
	if err != nil || st != 200 {
		return tok, cd, fmt.Sprintf("renew answered %d %q (%v), want 200", st, code, err)
	}
	var ge entity.Entity
	var g types.CapabilityGrantData
	if ecf.Decode(rd.Result, &ge) != nil || ge.Type != types.TypeCapGrant || ecf.Decode(ge.Data, &g) != nil || g.Token.IsZero() {
		return tok, cd, "renew's result is no system/capability/grant naming a token"
	}
	tok, ok := resp.Included[g.Token]
	if !ok {
		return tok, cd, fmt.Sprintf("the response's included does not carry the granted token %s", g.Token)
	}
	tok = entity.Entity{Type: tok.Type, Data: tok.Data, ContentHash: g.Token}
	var granter entity.Entity
	for _, e := range resp.Included {
		if e.Type == types.TypePeer && derivesToPeer(e, target) {
			granter = e
		}
	}
	if granter.Type == "" {
		return tok, cd, "the response's included holds no system/peer deriving to the target, the granter"
	}
	signed := false
	for _, e := range resp.Included {
		if e.Type == types.TypeSignature && capability.IsSignatureBy(e, granter, g.Token) {
			signed = true
		}
	}
	if !signed {
		return tok, cd, fmt.Sprintf("the response's included holds no signature over the token %s by the target that verifies", g.Token)
	}
	inc := map[hash.Hash]entity.Entity{grantee.ContentHash: grantee}
	for h, e := range resp.Included {
		inc[h] = entity.Entity{Type: e.Type, Data: e.Data, ContentHash: h}
	}
	if !capability.MintedFor(tok, inc, crypto.PeerID(target), grantee.ContentHash) {
		return tok, cd, "the renewed token is not a capability the target signed and granted to the harness identity"
	}
	cd, err = types.CapabilityTokenDataFromEntity(tok)
	if err != nil {
		return tok, cd, "the renewed token does not decode: " + err.Error()
	}
	return tok, cd, ""
}

// probeRenewDialer1 is RENEW-DIALER-1: the end that dialed serves renew for
// the grant it issued (-M M1), and counts it against §4.10(h).
func probeRenewDialer1(ctx context.Context, client *PeerClient) CheckOutcome {
	if !client.GrantsAllow("system/peer/transport/*") {
		return SkipCheck("connection grants do not allow writes under system/peer/transport/* — run with -identity framework-admin")
	}
	kp, pattern, err := pIdentity()
	if err != nil {
		return FailCheck("generate the harness identity: " + err.Error())
	}
	hid, err := kp.IdentityEntity()
	if err != nil {
		return FailCheck(err.Error())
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
		return g.noDial("for RENEW-DIALER-1")
	}
	target := string(client.RemotePeerID())
	sess := g.acceptedFrom(target)
	if sess == nil {
		return FailCheck("the target delivered a grant, and the harness holds no established session from it to renew on")
	}
	rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	resp, err := sess.Renew(rctx)
	if err != nil {
		return FailCheck(fmt.Sprintf("connect:renew down the session the target dialed: %v — the dialing end serves renew for the grant it issued (%s)", err, renewDialer1Ref))
	}
	_, cd, why := renewDelivers(resp, target, hid)
	if why != "" {
		return FailCheck(why + " (" + renewDialer1Ref + ")")
	}
	if len(cd.Grants) == 0 {
		return FailCheck("the renewed grant covers nothing, though the target's entry for the harness grants tree and capability get (" + renewDialer1Ref + ")")
	}

	// Control: renew past §4.10(h). Stop at the first 429; never send past
	// it, so the run spends no more of the target's handshake budget than
	// its own per-source bound.
	sent, limited, other := renewUntilLimited(ctx, sess, 1500, 3*time.Second)
	// Let the target's one-second window turn before the next row dials.
	time.Sleep(1100 * time.Millisecond)
	if other != "" {
		return FailCheck("control: " + other + " (" + renewDialer1Ref + ")")
	}
	if !limited {
		// -M Am. 2 section 10.5 (R-M6): a control that cannot fire is INCONCLUSIVE,
		// never a pass.
		return WarnCheck(fmt.Sprintf("INCONCLUSIVE control: %d renews on one session within 3 s and none was 429 rate_limited; the bound is the deployment's (§4.10(h)), so it may be above that, and a control that does not fire is never a pass (-M Am. 2 section 10.5). The renew itself held (200, a grant the target signed for the harness)", sent))
	}
	return PassCheck(fmt.Sprintf("the dialing end served renew: 200, a grant it signed for the harness, verifiable from the response; control: 429 rate_limited within %d renews", sent))
}

// renewUntilLimited sends renews on sess, sixteen at a time, until one is 429
// rate_limited, max are sent, or within elapses. other names any answer that
// is neither 200 nor 429 rate_limited.
func renewUntilLimited(ctx context.Context, sess *peer.Connection, max int, within time.Duration) (sent int, limited bool, other string) {
	var n atomic.Int64
	var hit atomic.Bool
	var mu sync.Mutex
	var wg sync.WaitGroup
	stop := time.Now().Add(within)
	for w := 0; w < 16; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !hit.Load() && time.Now().Before(stop) && n.Add(1) <= int64(max) {
				rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
				resp, err := sess.Renew(rctx)
				cancel()
				if err != nil {
					mu.Lock()
					if other == "" {
						other = "a renew got no answer: " + err.Error()
					}
					mu.Unlock()
					hit.Store(true)
					return
				}
				st, code, _, _ := extractStatusAndCode(resp)
				switch {
				case st == 429 && code == "rate_limited":
					hit.Store(true)
					mu.Lock()
					limited = true
					mu.Unlock()
				case st != 200:
					mu.Lock()
					if other == "" {
						other = fmt.Sprintf("a renew answered %d %q, neither 200 nor 429 rate_limited", st, code)
					}
					mu.Unlock()
					hit.Store(true)
				}
			}
		}()
	}
	wg.Wait()
	sent = int(n.Load())
	if sent > max {
		sent = max
	}
	return sent, limited, other
}

// probeRenewEmpty1 is RENEW-EMPTY-1 at the dialing end: a dialer whose floor
// and policy give the harness nothing answers renew 200 with grants: [].
func probeRenewEmpty1(ctx context.Context, client *PeerClient) CheckOutcome {
	if !client.GrantsAllow("system/peer/transport/*") {
		return SkipCheck("connection grants do not allow writes under system/peer/transport/* — run with -identity framework-admin")
	}
	target := string(client.RemotePeerID())
	// renewOn has the target dial the harness as kp and renews down the
	// session it opened. It waits for the target's authenticate, not for a
	// grant: a dialer that serves the harness nothing may send none (§4.4).
	renewOn := func(kp crypto.Keypair) (*grantCatcher, entity.Envelope, string) {
		g, err := startGrantCatcher(kp)
		if err != nil {
			return nil, entity.Envelope{}, err.Error()
		}
		if err := dialHarnessUntil(ctx, client, g, func() bool { return g.authenticates() > 0 && g.acceptedFrom(target) != nil }); err != nil {
			g.close()
			if err == errNoDial {
				return nil, entity.Envelope{}, "dial"
			}
			return nil, entity.Envelope{}, err.Error()
		}
		sess := g.acceptedFrom(target)
		if sess == nil {
			g.close()
			return nil, entity.Envelope{}, "the harness holds no established session from the target"
		}
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		resp, err := sess.Renew(rctx)
		if err != nil {
			g.close()
			return nil, entity.Envelope{}, "connect:renew down the session the target dialed: " + err.Error()
		}
		return g, resp, ""
	}

	// Control: an entry granting one path → renew returns a grant carrying it.
	ckp, cpattern, err := pIdentity()
	if err != nil {
		return FailCheck(err.Error())
	}
	cid, _ := ckp.IdentityEntity()
	if err := pConfigure(ctx, client, cpattern, pNarrowGrants(), nil); err != nil {
		return FailCheck("control: configure the entry for the harness peer: " + err.Error())
	}
	g, resp, why := renewOn(ckp)
	if why == "dial" {
		return WarnCheck("INCONCLUSIVE: the target never dialed the harness peer, so the dialing end cannot be driven here")
	}
	if why != "" {
		return FailCheck("control: " + why)
	}
	_, cd, why := renewDelivers(resp, target, cid)
	g.close()
	if why != "" {
		return FailCheck("control (an entry granting one path): " + why + " (" + renewEmpty1Ref + ")")
	}
	if !grantsCarry(cd.Grants, pNarrowGrants()[0]) {
		return FailCheck(fmt.Sprintf("control: the entry grants tree get on /*/system/type/*, and the renewed grant (%d entries) does not carry it (%s)", len(cd.Grants), renewEmpty1Ref))
	}

	// The row: a fresh identity with no entry. What the target's
	// authenticate delivered says whether its floor gives the harness
	// anything; if it does, the state cannot be reached here.
	kp, _, err := pIdentity()
	if err != nil {
		return FailCheck(err.Error())
	}
	id, _ := kp.IdentityEntity()
	g, resp, why = renewOn(kp)
	if why == "dial" {
		return WarnCheck("INCONCLUSIVE: the target dialed for the control and not for the row")
	}
	if why != "" {
		return FailCheck(why)
	}
	defer g.close()
	if d := g.delivered(); len(d) > 0 {
		if dd, err := types.CapabilityTokenDataFromEntity(d[0].cap); err == nil && len(dd.Grants) > 0 {
			return SkipCheck(fmt.Sprintf(renewEmptyNotApplicableMarker+": the target's floor gives a harness it has no entry for %d grant entr(ies) at authenticate, so a dialing peer whose floor and policy give the harness nothing cannot be reached here (control held: an entry granting one path was renewed with it)", len(dd.Grants)))
		}
	}
	tok, cd, why := renewDelivers(resp, target, id)
	if why != "" {
		return FailCheck(why + " — an empty assembly's renew is 200 and a grant whose token covers nothing (" + renewEmpty1Ref + ")")
	}
	var m map[string]cbor.RawMessage
	if err := ecf.Decode(tok.Data, &m); err != nil {
		return FailCheck("the renewed token's data does not decode: " + err.Error())
	}
	if raw, ok := m["grants"]; !ok || !bytes.Equal(raw, []byte{0x80}) || len(cd.Grants) != 0 {
		return FailCheck(fmt.Sprintf("the renewed token's grants is %x (present %v); an empty assembly's grant is grants: [] (%s)", raw, ok, renewEmpty1Ref))
	}
	return PassCheck("a dialing peer whose floor and policy give the harness nothing renewed 200 with grants: [], signed and verifiable; control: an entry granting one path was renewed with it")
}

// grantsCarry reports whether gs holds an entry byte-identical to want.
func grantsCarry(gs []types.GrantEntry, want types.GrantEntry) bool {
	w, err := ecf.Encode(want)
	if err != nil {
		return false
	}
	for _, g := range gs {
		if b, err := ecf.Encode(g); err == nil && bytes.Equal(b, w) {
			return true
		}
	}
	return false
}
