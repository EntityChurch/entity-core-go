package validate

// Core §6.11(c) and §6.12, the caller's end of a failed send (keystone -09-c
// K-09c-2). The target holds a session to a harness peer B that it opened
// and used; B breaks the transport under the target's next request, after
// reading it and before answering. After connection_broken the outcome is
// unknown: the target answers the transport's code and resends nothing,
// since a resend is the author's, as a new request. Until -I was withdrawn
// the rule's only oracle coverage was the control of an -I row; go kept it
// as unit tests (core/peer, ext/conformance). This row drives it at any
// peer through its §7a dispatch-outbound, and its verdict is the number of
// echo EXECUTEs B reads, not only the code.

import (
	"context"
	"fmt"
	"time"
)

const (
	rowFailedSend = "a_send_the_transport_breaks_under_answers_503_and_is_not_resent"

	failedSendRef = "ENTITY-CORE-PROTOCOL 0.8.4.15 §6.11(c) (after connection_broken the outcome is unknown: a caller learns it from the operation's result, and resends only as a new request), §6.12 (connection_broken / recv_timeout, 503), §4.0 (a transport that ends under outstanding requests) — keystone -09-c K-09c-2. The target holds a session to harness peer B, opened and used by a first echo through its dispatch-outbound (GUIDE-CONFORMANCE §7a.1); B reads the target's second echo and breaks the transport with no CLOSE and no answer. The target answers 503 connection_broken or 503 recv_timeout, relayed or wrapped, and B reads no further echo: no redial resends it. Control: the first echo answered 200 and counted once at B"

	// failedSendWatch is how long B is watched after the target answers:
	// longer than a redial to a loopback listener takes.
	failedSendWatch = 1500 * time.Millisecond
)

func runFailedSendRow(ctx context.Context, r *CheckRunner, target *PeerClient) {
	r.Run(rowFailedSend, func() CheckOutcome { return probeFailedSend(ctx, target) })
}

// transportCode reports a 503 answer carrying one of §6.12's two codes for a
// send with no answer, relayed or wrapped.
func (o dialOutcome) transportCode() bool {
	ok := func(s int, code string) bool {
		return s == 503 && (code == "connection_broken" || code == "recv_timeout")
	}
	return ok(o.outerStatus, o.outerCode) || (o.outerStatus == 200 && ok(o.innerStatus, o.innerCode))
}

func probeFailedSend(ctx context.Context, target *PeerClient) CheckOutcome {
	if !target.HasConformanceHandlers(ctx) {
		return SkipCheck("target peer not run with --validate (system/validate/dispatch-outbound absent; the target originates only through it here)")
	}
	if !target.GrantsAllow("system/peer/transport/*") {
		return SkipCheck("connection grants do not allow writes under system/peer/transport/* — run with -identity framework-admin")
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()

	b, err := startNamedDialPeer()
	if err != nil {
		return FailCheck("harness: " + err.Error())
	}
	defer b.close()
	if _, err := target.TreePut(ctx, transportProfilePath(b.hexID), tcpProfileEntityFor(string(b.p.PeerID()), b.addr)); err != nil {
		return FailCheck(fmt.Sprintf("publish the harness peer's transport profile on the target: %v", err))
	}

	// Control: the first echo opens the target's session to B and is
	// answered, so the session is one the target believes open, and B's
	// count is shown to see the target's echoes.
	co, err := target.dispatchEchoTo(ctx, b)
	if err != nil {
		return FailCheck("control: " + err.Error())
	}
	if !co.answered() || co.innerStatus != 200 || b.echoFrames.Load() != 1 {
		return FailCheck(fmt.Sprintf("control failed: the first echo to B answered %s, and B read %d echo EXECUTE(s) (%s); want outer 200, inner 200 and one — without it the arm below is not attributable", co, b.echoFrames.Load(), b.counts()))
	}

	// Arm: B breaks every transport under the second echo.
	b.breakAt.Store(2)
	o, err := target.dispatchEchoTo(ctx, b)
	if err != nil {
		return FailCheck("arm: " + err.Error())
	}
	// A resend after the answer is still a resend.
	time.Sleep(failedSendWatch)
	n := b.echoFrames.Load()

	switch {
	case b.breaks.Load() == 0 || n < 2:
		return WarnCheck(fmt.Sprintf("INCONCLUSIVE: B broke nothing — the target's second echo never reached it (B read %d echo EXECUTE(s), %s; answer %s), so no send failed", n, b.counts(), o))
	case n > 2:
		return FailCheck(fmt.Sprintf("the send B broke under was resent: B read %d echo EXECUTEs after the control, want 1 (%s; answer %s). §6.11(c): after connection_broken the outcome is unknown, and a caller learns it from the operation's result and resends only as a new request — B ran the first one", n-1, b.counts(), o))
	case o.answered():
		return FailCheck(fmt.Sprintf("the echo B broke the transport under, and never answered, was answered %s (B %s)", o, b.counts()))
	case !o.transportCode():
		return FailCheck(fmt.Sprintf("the echo B broke the transport under was answered %s; §6.12 names the code for a send with no answer: 503 connection_broken (the transport closed before a response) or 503 recv_timeout (the per-request deadline), relayed or wrapped (B %s)", o, b.counts()))
	}
	return PassCheck(fmt.Sprintf("a send B broke the transport under, on a session the target had opened and used, answered %s and was not resent: B read exactly one echo EXECUTE for it (%s). Control: the first echo answered 200", o, b.counts()))
}
