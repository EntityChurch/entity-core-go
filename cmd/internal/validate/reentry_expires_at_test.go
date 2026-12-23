package validate

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/session"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/conformance"
)

// useChannelForTest runs the rest of t over the named binding.
func useChannelForTest(t *testing.T, name string) {
	t.Helper()
	prev := Channel
	if err := UseChannel(name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { Channel = prev })
}

// targetAuthorsItsOwn keeps the validator's ExecuteDefaults off what the
// in-process target authors. The defaults are process-global and stamp
// expires_at on every authored EXECUTE encoded over plain, so without this an
// in-process go target that omitted it would be repaired by the validator's
// own hook before the bytes reached the wire. A target in its own process
// never sees them.
func targetAuthorsItsOwn(t *testing.T, p *peer.Peer) {
	t.Helper()
	inner, target := types.ExecuteDefaults, p.Identity().ContentHash
	types.ExecuteDefaults = func(d *types.ExecuteData) {
		if d.Author == target || inner == nil {
			return
		}
		inner(d)
	}
	t.Cleanup(func() { types.ExecuteDefaults = inner })
}

// TestReentryOverPlainCarriesExpiresAt (keystone -09-c K-09c-3): over plain
// the target's sub-dispatch to the validator-as-B is unprotected (core §4.2a),
// so it carries expires_at, and the reentry row passes against go.
//
// Mutation witness (run 2026-12-10, not in CI): with Connection.requestExpiry
// (core/peer/connection.go) returning nil, the B-side refuses the sub-dispatch
// 400 invalid_request and this test is red ("the target's sub-dispatch to the
// validator was unprotected and carried no expires_at ...").
func TestReentryOverPlainCarriesExpiresAt(t *testing.T) {
	useChannelForTest(t, session.ChannelPlain)
	p, client, ctx := sessionPeerWith(t,
		peer.WithAcceptPlain(true),
		peer.WithHandler(conformance.PatternEcho, conformance.NewEchoHandler()),
		peer.WithHandler(conformance.PatternDispatchOutbound, conformance.NewDispatchOutboundHandler()))
	targetAuthorsItsOwn(t, p)
	if ch := client.sessionConn.Channel(); ch != session.ChannelPlain {
		t.Fatalf("harness: the client runs over %q, want plain", ch)
	}
	st := client.ArmReentryEcho()
	defer client.DisarmReentryEcho()
	hits, err := client.SendDispatchOutboundProbe(ctx, "plain-reentry", st)
	if err != nil {
		t.Fatal(err)
	}
	if n, why := st.UnprotectedRefusals(); n != 0 {
		t.Fatalf("%d refusal(s): %s", n, why)
	}
	served := st.Served()
	if hits != 1 || len(served) != 1 {
		t.Fatalf("served %d (hits %d), want 1", len(served), hits)
	}
	ed, err := types.ExecuteDataFromEntity(served[0].Root)
	if err != nil || ed.ExpiresAt == nil {
		t.Fatalf("the served sub-dispatch carries no expires_at (%v)", err)
	}
}

// TestReentryBSideRefusesAnUnprotectedRequestWithoutExpiresAt is the B-side's
// judgement on its own: over plain, a request the target authored with no
// expires_at is refused 400 invalid_request, and one with it is served; over
// ecs the same request is protected by the channel and is served (§4.2a).
func TestReentryBSideRefusesAnUnprotectedRequestWithoutExpiresAt(t *testing.T) {
	for _, tc := range []struct {
		channel string
		refuse  bool
	}{
		{session.ChannelPlain, true},
		{session.ChannelECS, false},
	} {
		t.Run(tc.channel, func(t *testing.T) {
			useChannelForTest(t, tc.channel)
			p, client, _ := sessionPeerWith(t, peer.WithAcceptPlain(true))
			req := types.ExecuteData{RequestID: "r", URI: "entity://x/" + conformance.PatternEcho, Operation: "echo", Author: p.Identity().ContentHash}
			status, code, _ := client.unprotectedRefusal(req)
			if tc.refuse && (status != 400 || code != "invalid_request") {
				t.Fatalf("over %s, a target-authored request with no expires_at: %d %q, want 400 invalid_request", tc.channel, status, code)
			}
			if !tc.refuse && status != 0 {
				t.Fatalf("over %s, a target-authored request with no expires_at was refused %d %q: the channel protects it", tc.channel, status, code)
			}
			exp := uint64(1)
			req.ExpiresAt = &exp
			if status, code, _ := client.unprotectedRefusal(req); status != 0 {
				t.Fatalf("over %s, a request carrying expires_at was refused %d %q", tc.channel, status, code)
			}
		})
	}
}
