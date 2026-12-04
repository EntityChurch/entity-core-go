package validate

import "context"

const catConnectivity = "connectivity"

// RunConnectivity is the exported alias; external callers (e.g.,
// validate-peer main wiring a non-suite category like
// conformance_passthrough) use this. The internal callers continue to
// use the unexported runConnectivity to keep the call graph stable.
func RunConnectivity(ctx context.Context, client *PeerClient) ([]CheckResult, bool) {
	return runConnectivity(ctx, client)
}

// runConnectivity performs connection and handshake checks.
// Returns the check results and whether the client is ready for further checks.
func runConnectivity(ctx context.Context, client *PeerClient) ([]CheckResult, bool) {
	r := newCheckRunnerCtx(ctx, catConnectivity)

	// --- Declare all checks ---

	r.Declare("tcp_connect", "ENTITY-CORE-PROTOCOL §4.0a — a listening peer accepts ecs over TCP [MUST · reach]")

	// --- Run checks ---

	r.Run("tcp_connect", func() CheckOutcome {
		if err := client.Connect(ctx); err != nil {
			return FailCheck("TCP connection failed: " + err.Error())
		}
		return PassCheck("TCP connection established")
	})

	// Handshake sub-checks are produced by PerformHandshake (in client.go).
	// These use the old CheckResult API directly — append them after our
	// runner-managed checks.
	results := r.Results()

	if !r.Passed("tcp_connect") {
		return results, false
	}

	connectChecks := client.PerformHandshake(ctx)
	results = append(results, connectChecks...)
	// The harness's own policy entry (conformance handlers + its grants). Not a
	// check.
	handshakeOK := true
	for _, c := range connectChecks {
		if c.Severity == Fail {
			handshakeOK = false
		}
	}
	if handshakeOK {
		client.HarnessEntry = client.AcquireHarnessEntry(ctx)
	}

	// SPEC-FINDING F12: negative proof-of-possession probes (nonce-echo +
	// signature verification at §4.6). These use fresh connections, so they
	// run independent of the main handshake's success.
	if !SessionMode {
		// The nonce handshake's probes. On a session (S-2) there is no hello
		// request and no nonce; session_layer drives the session's own.
		results = append(results, runHandshakeProofChecks(ctx, client.Addr())...)
	}

	// S2: request_id correlation — the peer MUST echo the EXECUTE's
	// request_id (§6.11(b)/§3.3:742). Runs on the established connection.
	results = append(results, runRequestIDEchoProbe(ctx, client)...)

	// EXTENSION-NETWORK §5.1/§12.1 keepalive ping/pong (Amendment 12
	// rung 2). Full profile only; runs on the established connection.
	results = append(results, runKeepalivePingProbe(ctx, client)...)

	// §3.3 status-code table, the two oracle-drivable rows (501 slot +
	// 404 handler_not_found), generalized from the retired-synonym incident
	// per §9.1 (0.8.2.7). Runs on the established connection.
	results = append(results, runSection33CodeProbe(ctx, client)...)

	return results, client.Connected()
}
