package validate

import (
	"context"
	"encoding/json"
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
		if c.Severity != Skip || !isNotApplicable(c) || !strings.Contains(c.Message, `404/"handler_not_found"`) {
			t.Errorf("%s: %s: %s — want not-applicable naming the 404", c.Name, c.Severity, c.Message)
			continue
		}
		report.Add(c)
	}
	if report.HasFailures() {
		t.Error("the gate counts a B2 not-applicable row against the peer")
	}
	// CONFORMANCE-SUITE §5: "not a pass and is not counted in the figure"
	// (keystone K-09a-3): outside total and skipped, in a field of its own.
	if n := len(report.Checks); report.Summary.NotApplicable != n || report.Summary.Total != 0 || report.Summary.Skipped != 0 {
		t.Errorf("%d not-applicable rows: summary total=%d skipped=%d not_applicable=%d, want 0, 0, %d",
			n, report.Summary.Total, report.Summary.Skipped, report.Summary.NotApplicable, n)
	}
}

// TestNotApplicableRowsAreOutsideTheFigure is K-09a-3 without a peer, through
// both summation paths (Add, and ExcludeCategories, which every gate pass
// takes) and the JSON a third party reads.
func TestNotApplicableRowsAreOutsideTheFigure(t *testing.T) {
	report := NewReport("test")
	report.Add(CheckResult{Category: catSecurity, Name: "ran", Severity: Pass})
	report.Add(CheckResult{Category: catSecurity, Name: "na", Severity: Skip, Message: keepNotApplicableMarker + ": probe answered 404"})
	report.Add(CheckResult{Category: "other", Name: "gone", Severity: Pass})
	report.ExcludeCategories(map[string]bool{"other": true})
	s := report.Summary
	if s.Total != 1 || s.Passed != 1 || s.Skipped != 0 || s.NotApplicable != 1 {
		t.Fatalf("summary %+v: want total 1, passed 1, skipped 0, not_applicable 1", s)
	}
	if len(report.Checks) != 2 {
		t.Fatalf("%d rows listed, want 2: a not-applicable row is still reported, only not counted", len(report.Checks))
	}
	b, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"total":1,`) || !strings.Contains(string(b), `"skipped":0,`) || !strings.Contains(string(b), `"not_applicable":1`) {
		t.Errorf("JSON summary does not carry the figure as §5 states it: %s", b)
	}
	if report.HasFailures() {
		t.Error("a not-applicable row failed the run")
	}
}

// TestKeepRowsAtAPeerWithTheSignatureHandlerRun is B-e, the control: where a
// handler answers the probe the rows run, so none is not-applicable.
func TestKeepRowsAtAPeerWithTheSignatureHandlerRun(t *testing.T) {
	for _, c := range keepRowsAgainst(t, peer.WithHandler(protocol.SignatureHandlerPattern, protocol.NewSignatureHandler())) {
		if isNotApplicable(c) || strings.Contains(c.Message, keepNotApplicableMarker) {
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

// TestOnlyARuledNotApplicableLeavesTheFigure: RENEW-EMPTY-1's not-applicable
// (-M Am. 1 §9.7) is counted as the keep rows' is, and a SKIP that merely says
// "not applicable" in its own words is still scored against the peer.
func TestOnlyARuledNotApplicableLeavesTheFigure(t *testing.T) {
	report := NewReport("test")
	report.Add(CheckResult{Category: catSecurity, Name: rowRenewEmpty1, Severity: Skip, Message: renewEmptyNotApplicableMarker + ": the floor gives the harness 3 grant entries"})
	if report.Summary.NotApplicable != 1 || report.Summary.Total != 0 || report.HasFailures() {
		t.Fatalf("RENEW-EMPTY-1 not-applicable: summary %+v, failures %v; want not_applicable 1, total 0, no failure", report.Summary, report.HasFailures())
	}
	report.Add(CheckResult{Category: catSecurity, Name: "some_other_row", Severity: Skip, Message: "not applicable: this row could not look"})
	if report.Summary.Skipped != 1 || !report.HasFailures() {
		t.Errorf("an unruled 'not applicable' SKIP left the figure or the gate: summary %+v", report.Summary)
	}
}
