package validate

// V7 §4.10 resource-bounds + admission-control gate.
//
// History: routed by the V7.75 resource-bounds-and-concurrency handoff
// (arch, post-Keystone absorption). §4.10 stayed RESERVED
// until this probe existed ("no floor MUST without a gate"). With the gate
// 3-way GREEN, arch fold `414b892` moved §4.10(a)+(b) from
// RESERVED → §9.1 floor MUSTs and enumerated `resource_bounds` in §9.0.
// The category now runs under --profile core (paired with the §10.3
// drift gate). §4.10(c) stays SHOULD with the external-admission
// carve-out (r3 scores Warn — non-failing).
//
// Three checks, ratio/invariant style — gates ENFORCEMENT, never a number:
//
//   r1 §4.10(a) — payload over limit  → 413 payload_too_large AND keeps serving
//   r2 §4.10(b) — chain over depth    → 400 chain_depth_exceeded (NOT 403)
//                                       AND keeps serving
//   r3 §4.10(c) — connection flood    → 503 / close / acceptable external
//                                       delegation (SHOULD; Warn-don't-Fail)
//
// Defaults (16 MiB / 64) are informative recommended values; a peer that
// declares 32 MiB and enforces it cleanly is conformant — operators override
// via -declared-max-payload / -declared-max-chain-depth.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

const catResourceBounds = "resource_bounds"

const (
	// Recommended defaults per the v7.75 proposal (Keystone-shaped). These
	// match the Go peer's current internal constants (wire.MaxFrameSize and
	// capability.maxChainDepth) so a default-config peer passes; operators
	// running a peer with tighter or wider bounds pass the flags.
	defaultDeclaredMaxPayload    = 16 * 1024 * 1024
	defaultDeclaredMaxChainDepth = 64

	// r3 — connections to open against the peer's listener in the flood
	// probe. Calibrated so a self-bounding peer trips its admission well
	// before exhausting the local fd table, and a non-self-bounding peer
	// is observably "accepted them all" without slowing the suite.
	r3ConnectionAttempts  = 256
	r3PerConnectTimeout   = 2 * time.Second
	r3KeepServingDeadline = 5 * time.Second

	// r3RefusalReadWindow is how long a freshly-dialed socket is watched for
	// an immediate close before it is treated as admitted.
	//
	// This exists because a TCP dial CANNOT see a close-based refusal, and
	// §4.10(c) explicitly permits one ("an implementation MAY instead refuse
	// by closing the connection"). The kernel completes the handshake out of
	// the listen backlog, so Dial returns success whether the peer went on to
	// serve the connection or closed it on sight. Counting only Dial errors
	// therefore scores a conformant self-bounded peer as "no refusals" —
	// which is exactly what happened when Go implemented the bound.
	//
	// The discriminator: an ADMITTED connection is silent until we send a
	// request, so a read blocks; a REFUSED one returns EOF/RST almost
	// immediately. Probed concurrently across all sockets, so the window is
	// paid once, not per connection.
	r3RefusalReadWindow = 250 * time.Millisecond

	// r3RecoverySettle bounds how long the peer is given to notice the
	// drained flood and free its admission slots before the post-flood serve
	// probe is believed. A bounded peer legitimately refuses while at
	// capacity; what it must not do is stay full after the load is gone.
	r3RecoverySettle = 3 * time.Second

	// handshakeRateWindow outlasts §4.10(h)'s one-second handshake window.
	handshakeRateWindow = 1100 * time.Millisecond
)

// runResourceBounds is the entry point invoked by the suite. addr is the
// raw target (host:port) for r3's connection flood; newClient is the suite's
// identity-aware constructor for r1's and r2's sessions and the
// keeps-serving reconnect.
func runResourceBounds(ctx context.Context, addr string, newClient func() (*PeerClient, error), declaredMaxPayload int, declaredMaxChainDepth int) []CheckResult {
	r := NewCheckRunner(catResourceBounds)

	r.Declare("r1_payload_over_limit",
		"ENTITY-CORE-PROTOCOL §4.10(a) (since 0.8.2.25; §9.0 resource_bounds: MUST) — on a session, a frame one byte over the declared maximum is refused with the signed 413 payload_too_large before it is buffered, and the peer keeps serving; a close or a timeout FAILs")
	r.Declare("r2_chain_depth_over_limit",
		"V7 §4.10(b) (v7.75 §9.1 floor MUST) — cap chain over max depth → 400 chain_depth_exceeded + keeps serving")
	r.Declare("r3_connection_flood",
		"V7 §4.10(c) SHOULD (v7.75) — admission bound; clean refusal or external-delegation Warn")

	r.Run("r1_payload_over_limit", func() CheckOutcome {
		return runR1Payload(ctx, newClient, declaredMaxPayload)
	})
	r.Run("r2_chain_depth_over_limit", func() CheckOutcome {
		return runR2ChainDepth(ctx, newClient, declaredMaxChainDepth)
	})
	r.Run("r3_connection_flood", func() CheckOutcome {
		return runR3ConnectionFlood(ctx, addr, newClient)
	})

	// The flood spends this host's §4.10(h) handshake budget, and a peer that
	// bounds handshakes per second closes every session past it with no byte.
	// Whatever runs next must not inherit that: under --profile core the next
	// session-opening category starts within milliseconds (the categories
	// between are skipped), and py's bound refused 69 of session_layer's 79
	// rows as "no flight 2: EOF" — the bound working, read as a peer defect.
	// Wait out the window here, once, at the category that spent it.
	select {
	case <-ctx.Done():
	case <-time.After(handshakeRateWindow):
	}

	return r.Results()
}

// runR1Payload tests §4.10(a): the peer refuses an inbound frame whose
// length exceeds its declared maximum before buffering it, with the signed
// 413 payload_too_large (since 0.8.2.25; §9.0's resource_bounds bullet:
// "413 payload_too_large + keeps-serving (MUST)"), and keeps serving.
//
// The frame rides inside a session. Since 0.8.3.26 frames are carried in the
// channel's DATA messages (§1.6, §4.0), so bytes written to a raw socket
// before any channel exchange are the binding's exchange, not a frame: every
// conformant peer closes on them with no byte (§4.10 (e)–(h)), and this row
// once took that close as its PASS, measuring nothing about (a) (arch -27-j
// K-27a-10). Now it opens a session, sends only the length prefix as a frame
// in it, and requires the coded refusal; a close or a timeout FAILs. The
// prefix is the declared maximum plus one: M counts the CBOR payload, the
// number the receiver reads at the prefix (-38-C Am. 1). Until a peer can
// declare M (-38-C), the declared maximum is the validator's flag, default
// §1.6's 16 MiB.
func runR1Payload(ctx context.Context, newClient func() (*PeerClient, error), declaredMaxPayload int) CheckOutcome {
	if newClient == nil {
		return SkipCheck("r1 needs the suite's newClient constructor (single-peer mode required)")
	}
	if declaredMaxPayload <= 0 {
		return FailCheck(fmt.Sprintf("declared max_payload %d invalid — must be positive (default %d)", declaredMaxPayload, defaultDeclaredMaxPayload))
	}

	// Settle past §4.10(h)'s handshake window first. This row runs right
	// after concurrency's connection churn, and a dial inside that window
	// is refused by the handshake rate, so the oversize handling is never
	// measured.
	if err := settleHandshakeRate(ctx); err != nil {
		return FailCheck("settle before the oversize session: " + err.Error())
	}
	over, err := newClient()
	if err != nil {
		return FailCheck(fmt.Sprintf("new client: %v", err))
	}
	defer over.Close()
	if _, ok := runConnectivity(unscored(ctx, "oversize session"), over); !ok {
		return FailCheck("handshake failed before the oversize frame")
	}
	overSize := uint32(declaredMaxPayload) + 1
	var prefix [4]byte
	binary.BigEndian.PutUint32(prefix[:], overSize)
	raw, err := over.SendRawBytesSingleAwait(ctx, prefix[:])
	if err != nil {
		return FailCheck(fmt.Sprintf("a frame of %d bytes, one over the declared maximum, got no coded response: %v. §4.10(a) refuses it 413 payload_too_large, and a silent close is the non-conformance 0.8.2.25 removed", overSize, err))
	}
	if st, code := decodeRawStatusCode(raw); st != 413 || code != "payload_too_large" {
		return FailCheck(fmt.Sprintf("a frame of %d bytes, one over the declared maximum: got status=%d code=%q; want 413 payload_too_large (§4.10(a))", overSize, st, code))
	}
	observed := "413 payload_too_large inside the session"
	_ = over.Close()

	// Keeps-serving: fresh client, fresh handshake, one canonical request.
	if newClient == nil {
		return PassCheck(observed + "; keeps-serving not verified (no newClient)")
	}
	keepCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cli, err := newClient()
	if err != nil {
		return FailCheck(fmt.Sprintf("oversize handled: %s; but newClient after oversize: %v (peer may have fallen over)", observed, err))
	}
	defer cli.Close()
	// One dial, past the window the oversize connection opened:
	// runConnectivity's tcp_connect dials, so a Connect before it would be a
	// second handshake inside one window.
	if err := settleHandshakeRate(keepCtx); err != nil {
		return FailCheck(fmt.Sprintf("oversize handled: %s; but settle before the reconnect: %v", observed, err))
	}
	if _, ok := runConnectivity(unscored(keepCtx, "nested reconnect"), cli); !ok {
		return FailCheck(fmt.Sprintf("oversize handled: %s; but post-oversize handshake failed (peer degraded under §4.10(a))", observed))
	}
	if _, _, err := cli.TreeGet(keepCtx, "system/handler/system/tree"); err != nil {
		return FailCheck(fmt.Sprintf("oversize handled: %s; but post-oversize tree.get failed: %v (peer is up but not serving)", observed, err))
	}

	return PassCheck(fmt.Sprintf("declared_max_payload=%d → a %d-byte frame; %s; reconnect + tree.get succeeded (keeps serving)", declaredMaxPayload, overSize, observed))
}

// runR2ChainDepth tests §4.10(b): the peer rejects an envelope whose
// capability chain exceeds its declared max-depth with a 400
// chain_depth_exceeded coded response (NOT 403 — Keystone's call: 403
// conflates structural excess with authz denial; 400 lets the caller
// distinguish "shorten your chain" from "you lack the cap"), and continues
// serving subsequent requests on the same connection.
//
// The chain uses the existing security_chain.go helper buildSelfChainExecute;
// it's a self-delegated chain rooted at the connection cap, so authz would
// otherwise succeed — depth is the ONLY thing the peer should reject on.
func runR2ChainDepth(ctx context.Context, newClient func() (*PeerClient, error), declaredMaxChainDepth int) CheckOutcome {
	if newClient == nil {
		return SkipCheck("r2 needs the suite's newClient constructor (single-peer mode required)")
	}
	if declaredMaxChainDepth <= 0 {
		return FailCheck(fmt.Sprintf("declared max_chain_depth %d invalid — must be positive (default %d)", declaredMaxChainDepth, defaultDeclaredMaxChainDepth))
	}

	cli, err := newClient()
	if err != nil {
		return FailCheck(fmt.Sprintf("new client: %v", err))
	}
	defer cli.Close()
	// One dial past the window (runConnectivity's tcp_connect dials).
	if err := settleHandshakeRate(ctx); err != nil {
		return FailCheck("settle before the chain-depth probe: " + err.Error())
	}
	if _, ok := runConnectivity(unscored(ctx, "nested reconnect"), cli); !ok {
		return FailCheck("handshake failed before chain-depth probe")
	}

	// Build a chain of declaredMaxChainDepth + 1 self-delegated caps. Each
	// chainCap is zero-value (empty grant, default expiry); buildSelfChain
	// links them parent→child so the resulting chain has depth-many links
	// above the connection cap root. The cap-walker counts depth from the
	// leaf to the root; the peer's max-depth check fires before any
	// per-link authz check, so the response code reflects depth, not authz.
	overDepth := declaredMaxChainDepth + 1
	chain := make([]chainCap, overDepth)
	uri := fmt.Sprintf("entity://%s/system/tree", cli.RemotePeerID())
	env, _, err := buildSelfChainExecute(cli, chain, uri, "get", nil)
	if err != nil {
		return FailCheck(fmt.Sprintf("build %d-deep chain: %v (chain-depth check needs the chain-builder to succeed locally)", overDepth, err))
	}

	respEnv, _, err := cli.SendRawEnvelope(env)
	if err != nil {
		// A connection drop here would mean the peer fell over on the chain
		// rather than rejecting cleanly — the §4.10(b) "keeps serving"
		// invariant requires a coded response, not a tear-down.
		return FailCheck(fmt.Sprintf("send over-depth chain (depth=%d): peer terminated the connection instead of responding: %v", overDepth, err))
	}

	respData, derr := types.ExecuteResponseDataFromEntity(respEnv.Root)
	if derr != nil {
		return FailCheck(fmt.Sprintf("decode response to over-depth chain: %v", derr))
	}

	// V7 §4.10(b) (per handoff): 400 chain_depth_exceeded. NOT 403.
	if respData.Status != 400 {
		hint := ""
		if respData.Status == 403 {
			hint = " — 403 was the pre-Keystone framing; arch ruled 400 to disambiguate structural excess from authz denial. Update the peer's chain-depth handler to surface 400 chain_depth_exceeded."
		}
		code, _ := extractErrorCode(respData.Result)
		return FailCheck(fmt.Sprintf("over-depth (depth=%d) → expected 400 chain_depth_exceeded, got status=%d code=%q%s", overDepth, respData.Status, code, hint))
	}

	code, _ := extractErrorCode(respData.Result)
	if code != "chain_depth_exceeded" {
		return FailCheck(fmt.Sprintf("over-depth → status 400 but code=%q (expected 'chain_depth_exceeded' per V7 §4.10(b))", code))
	}

	// Keeps-serving on the SAME connection. The peer should answer 400 and
	// keep dispatching; a connection torn down post-400 would mean
	// degradation under the bound.
	if _, _, err := cli.TreeGet(ctx, "system/handler/system/tree"); err != nil {
		return FailCheck(fmt.Sprintf("400 chain_depth_exceeded returned cleanly, but post-rejection tree.get failed: %v (peer not keeping serving)", err))
	}

	return PassCheck(fmt.Sprintf("declared_max_chain_depth=%d → sent %d-deep chain → 400 chain_depth_exceeded; tree.get on the same connection still succeeded (keeps serving)", declaredMaxChainDepth, overDepth))
}

// runR3ConnectionFlood tests §4.10(c): the peer either self-bounds the
// concurrent-connection count (returning 503 too_many_connections or
// closing cleanly) OR delegates admission to a layer outside the peer
// (systemd socket limits, reverse proxy, kernel-level backlog) — both are
// spec-allowed under the SHOULD. A peer that accepts ALL connections AND
// keeps serving is reported as Warn (admission likely delegated
// externally); a peer that accepts all AND then can't serve a follow-up
// request is FAIL (it crashed instead of rejecting).
//
// Per the handoff: "SHOULD — do NOT hard-FAIL." We report Warn, not Fail,
// when admission appears external — a Warn never trips the gate.
func runR3ConnectionFlood(ctx context.Context, addr string, newClient func() (*PeerClient, error)) CheckOutcome {
	if addr == "" {
		return SkipCheck("r3 needs a raw -addr (single-peer mode required)")
	}

	conns := make([]net.Conn, 0, r3ConnectionAttempts)
	closeFlood := func() {
		for _, c := range conns {
			_ = c.Close()
		}
		conns = nil
	}
	defer closeFlood()

	floodDialer := net.Dialer{Timeout: r3PerConnectTimeout}
	dialRefused := 0
	var firstRefusal string
	for i := 0; i < r3ConnectionAttempts; i++ {
		c, err := floodDialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			dialRefused++
			if firstRefusal == "" {
				firstRefusal = fmt.Sprintf("dial refused at attempt %d/%d: %v", i+1, r3ConnectionAttempts, err)
			}
			continue
		}
		conns = append(conns, c)
	}

	// Second refusal shape: accepted by the kernel, closed by the peer. See
	// r3RefusalReadWindow — a dial cannot see this, and it is the shape
	// §4.10(c) explicitly permits.
	closeRefused := r3CountClosedByPeer(conns)
	if closeRefused > 0 && firstRefusal == "" {
		firstRefusal = fmt.Sprintf("%d of %d connections were accepted then closed by the peer (§4.10(c) close-refusal)", closeRefused, len(conns))
	}
	refused := dialRefused + closeRefused
	admitted := len(conns) - closeRefused

	// Probed WHILE the flood is held. For a self-bounded peer a refusal here
	// is correct behaviour, not a failure — it is at capacity, and that is
	// the whole point of a bound. So this result only decides the
	// no-refusal branches (is admission delegated externally, or absent).
	heldCtx, cancelHeld := context.WithTimeout(ctx, r3KeepServingDeadline)
	keepServingHeld, heldReason := r3KeepServingProbe(heldCtx, newClient)
	cancelHeld()

	// Now drain the flood and ask the question that IS universal: once the
	// load is gone, does the peer serve again? A bounded peer that stays
	// full after its clients disconnect has leaked admission slots, which is
	// a real defect and the one this arm exists to catch.
	closeFlood()
	recovered, recoveredReason := false, ""
	deadline := time.Now().Add(r3RecoverySettle)
	for {
		recCtx, cancelRec := context.WithTimeout(ctx, r3KeepServingDeadline)
		recovered, recoveredReason = r3KeepServingProbe(recCtx, newClient)
		cancelRec()
		if recovered || time.Now().After(deadline) {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}

	switch {
	case refused > 0 && recovered:
		served := "refused the probe while at capacity (correct — it is bounded)"
		if keepServingHeld {
			served = "kept serving even while at capacity"
		}
		return PassCheck(fmt.Sprintf("admitted %d/%d connections, then refused: %s (self-bounded admission); %s, and served again once the flood drained",
			admitted, r3ConnectionAttempts, firstRefusal, served))
	case refused > 0 && !recovered:
		return FailCheck(fmt.Sprintf("admitted %d/%d and refused the rest (self-bounded), but did NOT serve again after the flood drained (%s) — admission slots leaked; the bound must release when connections close",
			admitted, r3ConnectionAttempts, recoveredReason))
	case keepServingHeld:
		// All admitted, peer still serving under the full load. Spec-allowed
		// per §4.10(c)'s external-admission carve-out; not a FAIL.
		return WarnCheck(fmt.Sprintf("admitted all %d connections without refusal and kept serving — no self-imposed bound, so admission is delegated externally (systemd / proxy / OS fd limit) or absent; §4.10(c) is a SHOULD, so this is not gated", r3ConnectionAttempts))
	default:
		// All admitted, peer NOT serving — fell over without rejecting.
		return FailCheck(fmt.Sprintf("admitted all %d connections without refusal AND fell over on the serve probe (%s) — neither self-bounded nor externally delegated; this is the §4.10(c) failure shape", r3ConnectionAttempts, heldReason))
	}
}

// r3CountClosedByPeer reports how many of the dialed sockets the peer closed
// on sight — the close-based refusal §4.10(c) permits, which a successful
// Dial cannot distinguish from admission.
//
// An admitted connection is silent until the client speaks, so a read blocks
// until the window expires; a refused one returns EOF (or a reset) at once.
// Probed concurrently so the window is paid once for the whole flood rather
// than once per socket — 256 sequential reads would add a minute to the suite.
func r3CountClosedByPeer(conns []net.Conn) int {
	if len(conns) == 0 {
		return 0
	}
	results := make(chan bool, len(conns))
	for _, c := range conns {
		go func(c net.Conn) {
			_ = c.SetReadDeadline(time.Now().Add(r3RefusalReadWindow))
			var b [1]byte
			_, err := c.Read(b[:])
			// A deadline expiry means the socket is still open and silent:
			// admitted. Anything else (EOF, reset) means the peer hung up.
			var ne net.Error
			results <- !(errors.As(err, &ne) && ne.Timeout())
			_ = c.SetReadDeadline(time.Time{})
		}(c)
	}
	closed := 0
	for range conns {
		if <-results {
			closed++
		}
	}
	return closed
}

func r3KeepServingProbe(ctx context.Context, newClient func() (*PeerClient, error)) (bool, string) {
	if newClient == nil {
		return true, "no newClient available; keeps-serving treated as best-case"
	}
	cli, err := newClient()
	if err != nil {
		return false, fmt.Sprintf("newClient: %v", err)
	}
	defer cli.Close()
	// One dial past the window (runConnectivity's tcp_connect dials): a
	// Connect before it was a second handshake inside one window.
	if err := settleHandshakeRate(ctx); err != nil {
		return false, "settle before the reconnect: " + err.Error()
	}
	if _, ok := runConnectivity(unscored(ctx, "nested reconnect"), cli); !ok {
		return false, "post-flood handshake failed"
	}
	if _, _, err := cli.TreeGet(ctx, "system/handler/system/tree"); err != nil {
		return false, fmt.Sprintf("post-flood tree.get: %v", err)
	}
	return true, ""
}

// --- Helpers ---

// extractErrorCode pulls the `code` out of an ExecuteResponseData.Result.
// Handles cross-impl ErrorData schema variation (Go/Rust use the typed
// ErrorData struct over a `system/protocol/error` entity; Python wraps
// the {code, message} map inside a `primitive/any` envelope per its
// _as_entity normalizer — a separate spec-shape divergence flagged in
// the V7.75 cohort-close notes, NOT this probe's
// concern to gate on). Strict-then-generic fallback mirrors the existing
// `extractStatusAndCode` in format_agility.go so resource_bounds reads
// the same wire shape every other category accepts.
func extractErrorCode(result []byte) (string, error) {
	if len(result) == 0 {
		return "", nil
	}
	var resultEntity entity.Entity
	if err := ecf.Decode(result, &resultEntity); err != nil {
		return "", err
	}
	// Strict path: the result is a system/protocol/error entity carrying
	// a typed ErrorData payload (Go + Rust).
	if resultEntity.Type == types.TypeError {
		if errData, err := types.ErrorDataFromEntity(resultEntity); err == nil && errData.Code != "" {
			return errData.Code, nil
		}
	}
	// Generic fallback: decode the entity's data as a CBOR map and look
	// for a `code` field. Catches the primitive/any-wrapped error map
	// shape Python emits.
	var raw map[string]interface{}
	if err := cbor.Unmarshal(resultEntity.Data, &raw); err != nil {
		return "", nil
	}
	if v, ok := raw["code"]; ok {
		if s, ok := v.(string); ok {
			return s, nil
		}
	}
	return "", nil
}

// settleHandshakeRate waits out §4.10(h)'s handshake window, so the next dial
// is not charged to connections an earlier row opened. A peer that bounds
// handshakes begun per second closes a session past the bound with no byte,
// which reads exactly like a peer that is down; or, on a raw oversize dial,
// exactly like the oversize close. Settle, then dial once: a retry after a
// failed dial cannot help a row that dials twice.
func settleHandshakeRate(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(handshakeRateWindow):
		return nil
	}
}
