package validate

import (
	"context"
	"fmt"
	"strings"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/httplive"
)

// The POST row drives ENTITY-CORE-PROTOCOL §4.2a on the http POST attachment
// (EXTENSION-NETWORK §6.5.2c): a POST is on no session, so an authored
// request on it is unprotected and MUST carry expires_at, and one without is
// 400 invalid_request at the structure step. go served such a request until
// 2026-11-16 (G-16b-1).
//
// It runs on peer A of the multi-peer cohort, the target, whose POST listener
// -http-peers names. A control with a deadline goes first: if the control is
// refused, the harness, not the rule, would explain the row's refusal, so the
// row FAILs rather than passing on it.
//
// Live http is FENCED at go, rust and py until NETWORK's redesign (arch
// ROUTING-2026-11-16-h §2): core §4.0 runs every session over an ordered byte
// stream and NETWORK §6.5.2c gives the POST attachment no handshake, so every
// POST is answered 501 unsupported_operation. Two questions, kept apart:
//
//   - The fence row: does the attachment answer as ruled? It POSTs the
//     pre-session hello and an authored EXECUTE (well formed, signed, with a
//     deadline, addressed to A) and PASSes when both come back 501
//     unsupported_operation in an envelope.
//   - Can a live http session be established at all? That decides the two
//     deadline rows. If the fence holds, no; otherwise the validator tries
//     the pre-session handshake. Where no session is established, the rows
//     read NOT APPLICABLE (a WARN): no authored request can arrive on one.
//     Only a peer that completes a handshake has its deadline measured.
//
// A peer whose attachment refuses with another code establishes no session
// either: its fence row FAILs on the shape, and its deadline rows are still
// NOT APPLICABLE.

const catPostUnprotected = "post_unprotected"

const (
	rowPostFence      = "post_fence_no_live_http_session_can_be_established"
	rowPostControl    = "post_control_an_authored_request_with_expires_at_is_served"
	rowPostNoDeadline = "post_authored_request_without_expires_at_is_400"
)

// liveHTTPFenced POSTs the pre-session hello and an authored EXECUTE
// addressed to target at url, and reports whether both were answered 501
// unsupported_operation in an envelope. evidence says what came back either
// way. The EXECUTE is complete — a self-rooted capability and its signature,
// params as an entity, a resource, expires_at — so a refusal of its structure
// cannot stand in for the fence.
func liveHTTPFenced(ctx context.Context, url string, target crypto.PeerID) (fenced bool, evidence string, err error) {
	kp, err := crypto.Generate()
	if err != nil {
		return false, "", err
	}
	ident, err := kp.IdentityEntity()
	if err != nil {
		return false, "", err
	}
	hello, _, err := protocol.CreateHelloExecute(kp, nil)
	if err != nil {
		return false, "", err
	}
	params, res, err := buildSimpleGetParams()
	if err != nil {
		return false, "", err
	}
	now := uint64(time.Now().UnixMilli())
	exp := now + 60_000
	capEnt, capSig, err := createCapabilityToken(types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
			Resources:  types.CapabilityScope{Include: []string{"/" + string(target) + "/*"}},
		}},
		Granter: types.SingleSigGranter(ident.ContentHash), Grantee: ident.ContentHash,
		CreatedAt: now - 1000, ExpiresAt: &exp,
	}, kp, ident)
	if err != nil {
		return false, "", err
	}
	get, err := protocol.CreateAuthenticatedExecute(kp, ident, capEnt, "post-fence-get",
		fmt.Sprintf("entity://%s/system/tree", target), "get", params, res,
		&protocol.AsyncDelivery{ExpiresAt: protocol.RequestDeadline(capability.FreshnessNow())})
	if err != nil {
		return false, "", err
	}
	get.Include(capSig)
	fenced = true
	var parts []string
	for _, probe := range []struct {
		name string
		env  entity.Envelope
	}{{"hello", hello}, {"authored EXECUTE", get}} {
		resp, rerr := httplive.NewClient(nil, url).RoundTrip(ctx, probe.env)
		if rerr != nil {
			return false, "", fmt.Errorf("%s: %w", probe.name, rerr)
		}
		st, code, _, xerr := extractStatusAndCode(resp)
		if xerr != nil {
			return false, "", fmt.Errorf("%s: %w", probe.name, xerr)
		}
		parts = append(parts, fmt.Sprintf("%s → %d/%q", probe.name, st, code))
		if st != 501 || code != "unsupported_operation" {
			fenced = false
		}
	}
	return fenced, strings.Join(parts, ", "), nil
}

// liveHTTPSession runs the validator's pre-session POST handshake at url. A
// nil error is a live http session.
func liveHTTPSession(ctx context.Context, url string) (*PeerClient, error) {
	c, err := NewPeerClient(url)
	if err != nil {
		return nil, err
	}
	if err := c.Connect(ctx); err != nil {
		c.Close()
		return nil, err
	}
	for _, hc := range c.PerformHandshake(ctx) {
		if hc.Severity == Fail {
			c.Close()
			return nil, fmt.Errorf("%s: %s", hc.Name, hc.Message)
		}
	}
	if !c.Connected() {
		c.Close()
		return nil, fmt.Errorf("the handshake did not establish")
	}
	return c, nil
}

// fenceRow scores the fence row from liveHTTPFenced's answer.
func fenceRow(fenced bool, evidence string, err error) CheckOutcome {
	if err != nil {
		return FailCheck("the fence probe did not complete: " + err.Error())
	}
	if !fenced {
		return FailCheck("the POST attachment does not answer as fenced (" + evidence + "): every POST is answered 501 unsupported_operation at every seat")
	}
	return PassCheck("fenced: " + evidence)
}

func runPostUnprotected(ctx context.Context, clients []*PeerClient, httpURLs []string) []CheckResult {
	r := NewCheckRunner(catPostUnprotected)
	control, row := rowPostControl, rowPostNoDeadline
	r.Declare(rowPostFence, "ENTITY-CORE-PROTOCOL §4.0 with EXTENSION-NETWORK §6.5.2c — the fence (arch ROUTING-2026-11-16-h §2): the POST attachment answers the pre-session hello and an authored EXECUTE each with an envelope carrying 501 unsupported_operation. The two rows below apply only where a live http session can be established")
	r.Declare(rowPostControl, "ENTITY-CORE-PROTOCOL §4.2a, §5.2 structure step, on the EXTENSION-NETWORK §6.5.2c http POST attachment — the control: an authored tree:get over POST carrying expires_at is served (200 or 404), so a refusal below is the deadline rule's")
	r.Declare(rowPostNoDeadline, "ENTITY-CORE-PROTOCOL §4.2a, §5.2 structure step, on the EXTENSION-NETWORK §6.5.2c http POST attachment — the same request with no expires_at → 400 invalid_request: a POST is on no session, so the request is unprotected")
	if len(httpURLs) == 0 || httpURLs[0] == "" {
		for _, n := range []string{rowPostFence, control, row} {
			r.Run(n, func() CheckOutcome { return SkipCheck("no -http-peers: peer A's POST listener is not named") })
		}
		return r.Results()
	}
	if len(clients) == 0 {
		for _, n := range []string{rowPostFence, control, row} {
			r.Run(n, func() CheckOutcome { return FailCheck("no peer client for A: the fence probe needs A's peer id") })
		}
		return r.Results()
	}
	target := clients[0].RemotePeerID()

	fenced, evidence, ferr := liveHTTPFenced(ctx, httpURLs[0], target)
	r.Run(rowPostFence, func() CheckOutcome { return fenceRow(fenced, evidence, ferr) })
	var c *PeerClient
	var err error
	if ferr == nil && fenced {
		err = fmt.Errorf("live http is fenced (%s)", evidence)
	} else if c, err = liveHTTPSession(ctx, httpURLs[0]); err == nil {
		defer c.Close()
	}
	if err != nil {
		na := "NOT APPLICABLE: no live http session can be established (" + err.Error() + "), so no authored request can arrive on one"
		r.Run(control, func() CheckOutcome { return WarnCheck(na) })
		r.Run(row, func() CheckOutcome { return WarnCheck(na) })
		return r.Results()
	}

	send := func(expiresAt *uint64) (uint, string, error) {
		params, res, perr := buildSimpleGetParams()
		if perr != nil {
			return 0, "", perr
		}
		rid := c.NextRequestID()
		env, perr := protocol.CreateAuthenticatedExecute(c.keypair, c.identityEntity, c.capEntity, rid,
			fmt.Sprintf("entity://%s/system/tree", c.remotePeerID), "get", params, res,
			&protocol.AsyncDelivery{ExpiresAt: expiresAt})
		if perr != nil {
			return 0, "", perr
		}
		for h, e := range c.authenticateIncluded {
			env.Include(entity.Entity{Type: e.Type, Data: e.Data, ContentHash: h})
		}
		raw, perr := c.sendAndReadResponse(ctx, rid, env)
		if perr != nil {
			return 0, "", perr
		}
		var resp entity.Envelope
		if perr := ecf.Decode(raw, &resp); perr != nil {
			return 0, "", perr
		}
		st, code, _, perr := extractStatusAndCode(resp)
		return st, code, perr
	}

	controlOK := false
	r.Run(control, func() CheckOutcome {
		st, code, serr := send(protocol.RequestDeadline(capability.FreshnessNow()))
		if serr != nil {
			return FailCheck(serr.Error())
		}
		if st != 200 && st != 404 {
			return FailCheck(fmt.Sprintf("answered %d/%q, want 200 or 404", st, code))
		}
		controlOK = true
		return PassCheck(fmt.Sprintf("%d: served over POST with expires_at", st))
	})
	r.Run(row, func() CheckOutcome {
		if !controlOK {
			return FailCheck("the control was not served, so this row cannot tell the deadline rule from the harness")
		}
		st, code, serr := send(nil)
		if serr != nil {
			return FailCheck(serr.Error())
		}
		if st != 400 || code != "invalid_request" {
			return FailCheck(fmt.Sprintf("answered %d/%q, want 400 invalid_request: an authored request on no session must carry expires_at", st, code))
		}
		return PassCheck("400 invalid_request")
	})
	return r.Results()
}
