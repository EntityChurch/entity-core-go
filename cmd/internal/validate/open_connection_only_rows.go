package validate

import (
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fxamacker/cbor/v2"
	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/conformance"
)

// Core -I and NETWORK §10.4 on the wire: a dispatch marked
// open_connection_only begins no session. The mark is local, so the row sets
// it at the peer under test through its §7a dispatch-outbound scaffold
// (`open_connection_only: true`: the handler marks its own sub-request, I1),
// and counts at a counterpart B over the wire. A dial is an authenticate
// begun at B. B's listener is published in the target's tree, so a dial
// would be accepted and counted: the control shows the count moving.
const (
	rowOCONoSession   = "open_connection_only_no_session_dials_nothing"
	rowOCOOpenSession = "open_connection_only_open_session_carries"
	rowOCOFailedSend  = "open_connection_only_failed_send_answers_the_transports_code"
)

const ocoRef = "ENTITY-CORE-PROTOCOL 0.8.4.12 §6.8, §6.12 (core -I I1/I2, folded); EXTENSION-NETWORK 1.25 §10 step 1a, §10.4"

// RequireOpenConnectionOnly says the target builds core -I: the rows are
// declared and run, and fail closed (validate-peer
// -require-open-connection-only; the gate sets it for the three kernels).
// Unset, the rows are not in the check set at all. -I is folded
// (ENTITY-CORE-PROTOCOL 0.8.4.12, EXTENSION-NETWORK 1.25), but keystone has
// not built it, so a peer measured without the flag sees exactly the set it
// would have seen without the rows. When keystone builds -I, the rows join
// the default set and this flag goes.
var RequireOpenConnectionOnly bool

func declareOpenConnectionOnlyRows(r *CheckRunner) {
	if !RequireOpenConnectionOnly {
		return
	}
	r.Declare(rowOCONoSession, ocoRef+" (rows I-1's refusal, NET-OPEN-ONLY-1) — the target knows B's listener and holds no session with B; its sub-dispatch to B, marked open_connection_only, answers 503 no_open_connection and B counts zero handshakes from it. Control: the same sub-dispatch unmarked reaches B, and B counts a handshake")
	r.Declare(rowOCOOpenSession, ocoRef+" (rows I-2, NET-OPEN-ONLY-4(a)) — with the session the control opened, the same marked sub-dispatch is answered by B, and B counts no new handshake")
	r.Declare(rowOCOFailedSend, "ENTITY-CORE-PROTOCOL 0.8.4.12 §6.8, §6.12 (core -I I1/I2, folded); EXTENSION-NETWORK 1.25 §10 step 1a, §10.4 (row NET-OPEN-ONLY-2) — the session to B is severed under the target's marked sub-dispatch, with no CLOSE reaching the target and B still reachable: it answers the transport's code (connection_broken or recv_timeout), never no_open_connection; B counts no dial after it; the target's system/peer/status for B is suspect / transport-error (or, after §5.4's grace, disconnected / transport-error: §5.4a keeps the episode's reason). Control: the same, unmarked, answers the same code with the same write and no dial")
}

// ocoCounterpart is B: a listening go peer serving system/validate/echo,
// counting the authenticate EXECUTEs it receives.
type ocoCounterpart struct {
	kp       crypto.Keypair
	identity entity.Entity
	p        *peer.Peer
	cancel   context.CancelFunc
	auths    atomic.Int64
}

func startOCOCounterpart() (*ocoCounterpart, error) {
	kp, err := crypto.Generate()
	if err != nil {
		return nil, err
	}
	id, err := kp.IdentityEntity()
	if err != nil {
		return nil, err
	}
	b := &ocoCounterpart{kp: kp, identity: id}
	p, err := peer.New(
		peer.WithIdentity(kp),
		peer.WithListenAddr("127.0.0.1:0"),
		peer.WithConnectionGrants(peer.OpenAccessGrants()),
		peer.WithSession(SessionMode),
		peer.WithHandler(conformance.PatternEcho, conformance.NewEchoHandler()),
		peer.WithWireHook("oco-dials", func(evt peer.WireEvent) {
			if evt.Direction != peer.WireInbound || evt.RootType != types.TypeExecute {
				return
			}
			var env entity.Envelope
			if ecf.Decode(evt.FrameBytes, &env) != nil {
				return
			}
			if ed, err := types.ExecuteDataFromEntity(env.Root); err == nil && ed.Operation == "authenticate" {
				b.auths.Add(1)
			}
		}),
	)
	if err != nil {
		return nil, fmt.Errorf("construct B: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	go p.ListenReady(ctx, ready)
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		cancel()
		p.Close()
		return nil, fmt.Errorf("B's listener never became ready")
	}
	b.p, b.cancel = p, cancel
	return b, nil
}

func (b *ocoCounterpart) stop() {
	b.cancel()
	b.p.Close()
}

// ocoProxy stands between the target and B's listener; B's address in the
// target's tree is the proxy's. Unarmed it forwards both ways. Armed, it
// cuts both sides of every connection the moment the target's next bytes
// arrive and forwards none of them: the request is lost on a session the
// target believed active, and no CLOSE reaches the target (core §4.0 (4), a
// truncated transport). B stays reachable through it, so a redial would be
// counted.
type ocoProxy struct {
	ln     net.Listener
	target string
	armed  atomic.Bool
	cuts   atomic.Int64
	mu     sync.Mutex
	conns  []net.Conn
}

func startOCOProxy(target string) (*ocoProxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	px := &ocoProxy{ln: ln, target: target}
	go px.serve()
	return px, nil
}

func (px *ocoProxy) addr() string { return px.ln.Addr().String() }

func (px *ocoProxy) serve() {
	for {
		a, err := px.ln.Accept()
		if err != nil {
			return
		}
		b, err := net.Dial("tcp", px.target)
		if err != nil {
			a.Close()
			continue
		}
		px.mu.Lock()
		px.conns = append(px.conns, a, b)
		px.mu.Unlock()
		go px.pipe(a, b, true)
		go px.pipe(b, a, false)
	}
}

func (px *ocoProxy) pipe(src, dst net.Conn, fromTarget bool) {
	buf := make([]byte, 64<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if fromTarget && px.armed.Load() {
				px.cuts.Add(1)
				src.Close()
				dst.Close()
				return
			}
			if _, werr := dst.Write(buf[:n]); werr != nil {
				src.Close()
				return
			}
		}
		if err != nil {
			dst.Close()
			return
		}
	}
}

func (px *ocoProxy) stop() {
	px.ln.Close()
	px.mu.Lock()
	for _, c := range px.conns {
		c.Close()
	}
	px.mu.Unlock()
}

// ocoOutcome is one dispatch-outbound to B: the outer answer, and B's
// answer as the target relayed it.
type ocoOutcome struct {
	outerStatus int
	outerCode   string
	innerStatus int
	innerCode   string
}

// refused reports the no_open_connection refusal, relayed or wrapped.
func (o ocoOutcome) refused() bool {
	return (o.outerStatus == 503 && o.outerCode == "no_open_connection") ||
		(o.outerStatus == 200 && o.innerStatus == 503 && o.innerCode == "no_open_connection")
}

// transportCode is the §6.12 transport code the outcome carries, relayed or
// wrapped, or "".
func (o ocoOutcome) transportCode() string {
	isTransport := func(c string) bool { return c == "connection_broken" || c == "recv_timeout" }
	switch {
	case o.outerStatus == 503 && isTransport(o.outerCode):
		return o.outerCode
	case o.outerStatus == 200 && o.innerStatus == 503 && isTransport(o.innerCode):
		return o.innerCode
	}
	return ""
}

func (o ocoOutcome) String() string {
	return fmt.Sprintf("outer=%d %q inner=%d %q", o.outerStatus, o.outerCode, o.innerStatus, o.innerCode)
}

// sendDispatchOutboundToB asks the target to dispatch echo to B under a
// credential B minted for it, marked or not.
func (c *PeerClient) sendDispatchOutboundToB(ctx context.Context, b *ocoCounterpart, capEnt, sig entity.Entity, marked bool) (ocoOutcome, error) {
	var out ocoOutcome
	capRaw, err := ecf.Encode(capEnt)
	if err != nil {
		return out, err
	}
	granterRaw, err := ecf.Encode(b.identity)
	if err != nil {
		return out, err
	}
	sigRaw, err := ecf.Encode(sig)
	if err != nil {
		return out, err
	}
	valueRaw, err := ecf.Encode(map[string]interface{}{"value": "open-connection-only"})
	if err != nil {
		return out, err
	}
	params := map[string]interface{}{
		"target":                 fmt.Sprintf("entity://%s/%s", b.p.PeerID(), conformance.PatternEcho),
		"operation":              "echo",
		"value":                  cbor.RawMessage(valueRaw),
		"reentry_capability":     cbor.RawMessage(capRaw),
		"reentry_granters":       []cbor.RawMessage{granterRaw},
		"reentry_cap_signatures": []cbor.RawMessage{sigRaw},
	}
	if marked {
		params["open_connection_only"] = true
	}
	paramsRaw, err := ecf.Encode(params)
	if err != nil {
		return out, err
	}
	paramsEnt, err := entity.NewEntity("primitive/any", cbor.RawMessage(paramsRaw))
	if err != nil {
		return out, err
	}
	uri := fmt.Sprintf("entity://%s/%s", c.remotePeerID, conformance.PatternDispatchOutbound)
	env, _, err := c.SendExecute(ctx, uri, "dispatch", paramsEnt, nil)
	if err != nil {
		return out, fmt.Errorf("send dispatch-outbound to B: %w", err)
	}
	respData, err := types.ExecuteResponseDataFromEntity(env.Root)
	if err != nil {
		return out, fmt.Errorf("decode dispatch-outbound response: %w", err)
	}
	out.outerStatus = int(respData.Status)
	if respData.Status != 200 {
		out.outerCode, _ = decodeResultErrorCode(respData)
		return out, nil
	}
	var outer entity.Entity
	if err := ecf.Decode(respData.Result, &outer); err != nil {
		return out, fmt.Errorf("decode dispatch-outbound result: %w", err)
	}
	var inner conformance.DispatchOutboundResult
	if err := ecf.Decode(outer.Data, &inner); err != nil {
		return out, fmt.Errorf("decode dispatch-outbound inner result: %w", err)
	}
	out.innerStatus = int(inner.Status)
	if inner.Status != 200 {
		var errEnt entity.Entity
		if ecf.Decode(inner.Result, &errEnt) == nil {
			if ed, err := types.ErrorDataFromEntity(errEnt); err == nil {
				out.innerCode = ed.Code
			}
		}
	}
	return out, nil
}

// ocoQuiet is how long B is watched for a dial after a refusal: longer than
// a dial to a loopback listener takes.
const ocoQuiet = 1500 * time.Millisecond

func runOpenConnectionOnlyRows(ctx context.Context, r *CheckRunner, target *PeerClient) {
	if !RequireOpenConnectionOnly {
		return
	}
	var b *ocoCounterpart
	var px *ocoProxy
	var capEnt, sig entity.Entity

	r.Run(rowOCONoSession, func() CheckOutcome {
		if !target.HasConformanceHandlers(ctx) {
			return SkipCheck("target peer not run with --validate (system/validate/dispatch-outbound absent; the mark is local and has no other entry point)")
		}
		var err error
		if b, err = startOCOCounterpart(); err != nil {
			return FailCheck("harness: " + err.Error())
		}
		if px, err = startOCOProxy(b.p.Addr().String()); err != nil {
			return FailCheck("harness: " + err.Error())
		}
		bHash, err := types.ComputePeerIdentityHashFromPeerID(b.p.PeerID())
		if err != nil {
			return FailCheck("harness: " + err.Error())
		}
		if _, err := target.TreePut(ctx, transportProfilePath(types.PeerIdentityHashHex(bHash)), tcpProfileEntityFor(string(b.p.PeerID()), px.addr())); err != nil {
			return FailCheck("harness: publish B's listener in the target's tree: " + err.Error())
		}
		resource := fmt.Sprintf("/%s/%s", b.p.PeerID(), conformance.PatternEcho)
		capEnt, _, sig, err = target.mintReentryCapBy([]string{"echo"}, func(g map[interface{}]interface{}) {
			g["resources"] = map[interface{}]interface{}{"include": []interface{}{resource}}
		}, b.kp, b.identity)
		if err != nil {
			return FailCheck("harness: mint B's credential for the target: " + err.Error())
		}
		if err := capability.RecordIssuance(b.p.Store(), b.p.LocationIndex().Set, capEnt); err != nil {
			return FailCheck("harness: B records its issuance: " + err.Error())
		}

		marked, err := target.sendDispatchOutboundToB(ctx, b, capEnt, sig, true)
		if err != nil {
			return FailCheck(err.Error())
		}
		time.Sleep(ocoQuiet)
		dialsMarked := b.auths.Load()

		ctl, err := target.sendDispatchOutboundToB(ctx, b, capEnt, sig, false)
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		dialsCtl := b.auths.Load()
		if ctl.outerStatus != 200 || ctl.innerStatus != 200 || dialsCtl == dialsMarked {
			return FailCheck(fmt.Sprintf("control: the unmarked sub-dispatch to B gave outer=%d %q inner=%d %q with B's handshakes %d→%d, want 200/200 and a handshake — without it a zero below is not evidence", ctl.outerStatus, ctl.outerCode, ctl.innerStatus, ctl.innerCode, dialsMarked, dialsCtl))
		}
		if dialsMarked != 0 {
			return FailCheck(fmt.Sprintf("the marked sub-dispatch dialed: B counted %d handshake(s) from it (outer=%d %q inner=%d %q); a dispatch marked open_connection_only begins no session (core -I I1)", dialsMarked, marked.outerStatus, marked.outerCode, marked.innerStatus, marked.innerCode))
		}
		if !marked.refused() {
			return FailCheck(fmt.Sprintf("the marked sub-dispatch with no session answered outer=%d %q inner=%d %q, want 503 no_open_connection relayed or wrapped (core -I I2)", marked.outerStatus, marked.outerCode, marked.innerStatus, marked.innerCode))
		}
		return PassCheck(fmt.Sprintf("marked: 503 no_open_connection, B counted 0 handshakes in %v; control unmarked: answered 200, B counted %d", ocoQuiet, dialsCtl))
	})

	r.Run(rowOCOOpenSession, func() CheckOutcome {
		if out, ok := r.Require(rowOCONoSession); !ok {
			return out
		}
		before := b.auths.Load()
		o, err := target.sendDispatchOutboundToB(ctx, b, capEnt, sig, true)
		if err != nil {
			return FailCheck(err.Error())
		}
		after := b.auths.Load()
		if o.outerStatus != 200 || o.innerStatus != 200 {
			return FailCheck(fmt.Sprintf("the marked sub-dispatch over the open session answered outer=%d %q inner=%d %q, want B's 200 (core -I I1: carried by a session already established)", o.outerStatus, o.outerCode, o.innerStatus, o.innerCode))
		}
		if after != before {
			return FailCheck(fmt.Sprintf("the marked sub-dispatch over the open session dialed: B's handshakes %d→%d", before, after))
		}
		return PassCheck(fmt.Sprintf("marked, with the session open: answered 200 by B, no new handshake (%d)", after))
	})

	r.Run(rowOCOFailedSend, func() CheckOutcome {
		if out, ok := r.Require(rowOCOOpenSession); !ok {
			return out
		}
		bHash, err := types.ComputePeerIdentityHashFromPeerID(b.p.PeerID())
		if err != nil {
			return FailCheck("harness: " + err.Error())
		}
		statusPath := types.PeerStatusPath(string(target.remotePeerID), bHash)

		// severedSend sends over the open session with the proxy armed and
		// reports the answer, whether the proxy cut a send, B's dials after
		// it within ocoQuiet, and the target's status for B.
		severedSend := func(marked bool) (ocoOutcome, int64, string, error) {
			cuts := px.cuts.Load()
			px.armed.Store(true)
			o, err := target.sendDispatchOutboundToB(ctx, b, capEnt, sig, marked)
			px.armed.Store(false)
			if err != nil {
				return o, 0, "", err
			}
			if px.cuts.Load() == cuts {
				return o, 0, "", fmt.Errorf("harness: the proxy cut nothing, so no send failed (%s)", o)
			}
			before := b.auths.Load()
			time.Sleep(ocoQuiet)
			dials := b.auths.Load() - before
			ent, _, err := target.TreeGet(ctx, statusPath)
			if err != nil {
				return o, dials, "", fmt.Errorf("read the target's status for B at %s: %w", statusPath, err)
			}
			sd, err := types.PeerStatusDataFromEntity(ent)
			if err != nil {
				return o, dials, "", fmt.Errorf("decode the target's status for B: %w", err)
			}
			return o, dials, sd.Status + " / " + sd.Reason, nil
		}
		// The seam writes suspect / transport-error. §5.4's grace may escalate
		// that episode to disconnected inside ocoQuiet, and §5.4a keeps the
		// reason that opened it, so disconnected / transport-error is the same
		// write, one rung on (a peer with a short keepalive gets there first;
		// the gate's does). Any other reason is not the seam's demotion.
		seamWrite := func(st string) bool {
			return st == types.PeerStatusSuspect+" / "+types.PeerStatusReasonTransportError ||
				st == types.PeerStatusDisconnected+" / "+types.PeerStatusReasonTransportError
		}
		const wantStatus = "suspect / transport-error, or disconnected / transport-error after §5.4's grace"

		marked, mDials, mStatus, err := severedSend(true)
		if err != nil {
			return FailCheck(err.Error())
		}
		if marked.refused() {
			return FailCheck(fmt.Sprintf("the marked sub-dispatch whose send failed answered %s: no_open_connection says no frame was sent, and one was; a failed send answers the transport's code, connection_broken or recv_timeout, and nothing resends it (§6.8, NETWORK §10.4)", marked))
		}
		if mDials != 0 {
			return FailCheck(fmt.Sprintf("after the marked sub-dispatch's send failed, B counted %d dial(s) from the target: nothing resends it (§6.11(c)), and under the mark nothing dials", mDials))
		}
		if !seamWrite(mStatus) {
			return FailCheck(fmt.Sprintf("after the marked sub-dispatch's send failed the target's status for B is %q, want %q: the seam demotes as it does for any send (NETWORK §10.4, §5.4a)", mStatus, wantStatus))
		}

		// Control: reopen the session unmarked, then the same severed send
		// unmarked.
		if o, err := target.sendDispatchOutboundToB(ctx, b, capEnt, sig, false); err != nil || o.outerStatus != 200 || o.innerStatus != 200 {
			return FailCheck(fmt.Sprintf("control: reopening the session to B gave %s %v, want 200/200", o, err))
		}
		ctl, cDials, cStatus, err := severedSend(false)
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		if ctl != marked {
			return FailCheck(fmt.Sprintf("the marked sub-dispatch whose send failed answered %s, and the unmarked control %s: a failed marked send answers as any send does (NETWORK §10.4)", marked, ctl))
		}
		if cDials != 0 || !seamWrite(cStatus) {
			return FailCheck(fmt.Sprintf("control: the unmarked failed send left %d dial(s) and status %q, want 0 and %q — without it the marked half is not compared against the same write", cDials, cStatus, wantStatus))
		}
		if code := marked.transportCode(); code != "" {
			return PassCheck(fmt.Sprintf("marked and unmarked: %s, no dial in %v, status %s", code, ocoQuiet, mStatus))
		}
		// The §7a.1 scaffold wraps a sub-dispatch that failed, and defines no
		// relay of its code; what the row can see is that the marked answer is
		// the unmarked one and is not no_open_connection.
		return PassCheck(fmt.Sprintf("marked and unmarked: the same answer (%s; the scaffold wraps the failed sub-dispatch, so its §6.12 code is not visible here), never no_open_connection, no dial in %v, status %s", marked, ocoQuiet, mStatus))
	})

	if px != nil {
		px.stop()
	}
	if b != nil {
		b.stop()
	}
}
