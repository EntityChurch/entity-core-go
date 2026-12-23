package validate

import (
	"context"
	"strings"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/ext/capability"
	"go.entitychurch.org/entity-core-go/ext/handlers"
)

// sessionPeerWith is an in-process session peer built from this tree, with
// the capability and handler extensions armed and the extra options given,
// and a handshaked session client on it.
func sessionPeerWith(t *testing.T, extra ...peer.Option) (*peer.Peer, *PeerClient, context.Context) {
	t.Helper()
	sessionDefaultsForTest(t)
	capH := capability.NewHandler()
	hH := handlers.NewHandler()
	opts := append([]peer.Option{peer.WithSession(true), peer.WithHandler("system/capability", capH), peer.WithHandler("system/handler", hH)}, extra...)
	p := startOrderPeer(t, opts...)
	capH.SetupAuthority(p.Keypair(), p.Identity())
	hH.SetupAuthority(p.Keypair(), p.Identity())
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)
	client, err := NewPeerClient(p.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	for _, c := range client.PerformHandshake(ctx) {
		if c.Severity == Fail {
			t.Fatalf("handshake: %s: %s", c.Name, c.Message)
		}
	}
	return p, client, ctx
}

// keepRowsAgainst runs every row that drives keep against an in-process peer
// built from this tree, with the extra options given, and returns the rows.
func keepRowsAgainst(t *testing.T, extra ...peer.Option) []CheckResult {
	t.Helper()
	_, client, _ := sessionPeerWith(t, extra...)
	r := NewCheckRunner(catSecurity)
	declareSignatureKeepRows(r)
	runSignatureKeepRows(r, client)
	return r.Results()
}

// TestKeepRowsAtAPeerWithNoSignatureHandlerAreNotApplicable is core
// PROPOSAL-POST-0.8.3.38-B Amendment 1 B2 (B-d): at a peer that registers no
// handler at system/signature every keep row, the two G7-a rows included, is
// not-applicable with the 404 named — never a PASS, and never a skip the gate
// counts against the peer. Until this change all eighteen PASSed there
// (keystone -08-e G-K08e-4, python and c).
func TestKeepRowsAtAPeerWithNoSignatureHandlerAreNotApplicable(t *testing.T) {
	results := keepRowsAgainst(t)
	if len(results) < 18 {
		t.Fatalf("%d keep rows ran, want at least 18", len(results))
	}
	report := NewReport("test")
	for _, c := range results {
		if c.Name == rowG7bStoreDepthNotDisclosed {
			continue // G7-b drives no keep
		}
		if c.Severity != Skip || !isConditionalHandlerSkip(c) || !strings.Contains(c.Message, `404/"handler_not_found"`) {
			t.Errorf("%s: %s: %s — want not-applicable naming the 404", c.Name, c.Severity, c.Message)
			continue
		}
		report.Add(c)
	}
	if report.HasFailures() {
		t.Error("the gate counts a B2 not-applicable row against the peer")
	}
}

// TestKeepRowsAtAPeerWithTheSignatureHandlerRun is B-e, the control: where a
// handler answers the probe the rows run, so none is not-applicable.
func TestKeepRowsAtAPeerWithTheSignatureHandlerRun(t *testing.T) {
	for _, c := range keepRowsAgainst(t, peer.WithHandler(protocol.SignatureHandlerPattern, protocol.NewSignatureHandler())) {
		if isConditionalHandlerSkip(c) || strings.Contains(c.Message, keepNotApplicableMarker) {
			t.Errorf("%s is not-applicable at a peer that registers system/signature: %s", c.Name, c.Message)
		}
	}
}

// TestKeepProbeNotHostedOnlyOnHandlerNotFound: only 404 handler_not_found
// makes the rows not-applicable. A handler's own 404, or any other answer,
// runs them.
func TestKeepProbeNotHostedOnlyOnHandlerNotFound(t *testing.T) {
	for _, c := range []struct {
		st   uint
		code string
		want bool
	}{
		{404, "handler_not_found", true},
		{404, "target_not_held", false},
		{404, "not_found", false},
		{501, "not_implemented", false},
		{403, "capability_denied", false},
		{200, "", false},
	} {
		if got := keepProbeNotHosted(c.st, c.code); got != c.want {
			t.Errorf("%d/%q: not hosted = %v, want %v", c.st, c.code, got, c.want)
		}
	}
}
