package validate

// Core §4.7, the dialing end: "the proof's peer_id is the peer it dialed".
// Every other row has the validator as the dialed party, so none of them can
// see a dialer that accepts whichever peer answers at the address it used
// (rust -09-e §2.1: a profile for B reaching C's listener sent authenticate,
// and every later dispatch to B, to C). Here the target dials: the validator
// writes a transport profile for a harness peer B whose address is another
// harness peer C's listener, then asks the target's §7a dispatch-outbound to
// send echo to B.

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
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/conformance"
)

const (
	rowDialNamedPeer = "a_dial_that_names_a_peer_refuses_a_listener_answering_as_another"

	dialNamedPeerRef = "ENTITY-CORE-PROTOCOL 0.8.4.15 §4.7 (the initiator authenticates the responder before it identifies itself: on the responder's first frame, the proof's peer_id is the peer it dialed; any failure ends the session with no byte) — the target holds a transport profile for harness peer B whose address is the listener of harness peer C, a different identity; asked through its dispatch-outbound (GUIDE-CONFORMANCE §7a.1) to send echo to B, it dials C's listener, and C reads no frame from it: no authenticate, no EXECUTE. The answer is a refusal. Neither ENTITY-CORE-PROTOCOL §4.7 nor its §6.12 names a code for an establishment that fails, so the row accepts the transport class go and rust answer, 502 or 503 relayed or wrapped, and WARNs on any other refusal. Control: a fresh B' whose profile names its own listener answers echo 200 and counts it (found at rust, its -09-e packet)"

	// dialNamedPeerWatch is how long C is watched after the target answers:
	// the dial ended before the answer, so this only catches a late frame.
	dialNamedPeerWatch = 300 * time.Millisecond
)

// namedDialPeer is a harness peer serving system/validate/echo on its own
// listener. It counts the TCP connections its listener accepts, every frame
// it reads, the authenticates among them, the other EXECUTEs, and the echoes
// its handler answers.
type namedDialPeer struct {
	kp       crypto.Keypair
	identity entity.Entity
	p        *peer.Peer
	ln       net.Listener
	addr     string
	hexID    string

	accepts  atomic.Int64
	frames   atomic.Int64
	auths    atomic.Int64
	executes atomic.Int64
	echoes   atomic.Int64
	// echoFrames counts the echo EXECUTEs read off the wire, whether or not
	// the handler ran: the failed-send row's verdict.
	echoFrames atomic.Int64
	// breakAt, when not zero, is the ordinal of the echo under which the
	// peer breaks every transport its listener accepted, before answering
	// (the failed-send row). breaks counts the times it did.
	breakAt atomic.Int64
	breaks  atomic.Int64

	mu    sync.Mutex
	conns []*peer.Connection
	raws  []net.Conn
}

// countingEcho is conformance's echo, counted, and broken under at the
// harness peer's breakAt.
type countingEcho struct {
	*conformance.EchoHandler
	d *namedDialPeer
}

func (e countingEcho) Handle(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	n := e.d.echoes.Add(1)
	if at := e.d.breakAt.Load(); at != 0 && n == at {
		e.d.breakTransports()
		return nil, fmt.Errorf("harness: the transport was broken under this request")
	}
	return e.EchoHandler.Handle(ctx, req)
}

// breakTransports closes every transport the listener accepted, with no
// CLOSE: to the dialer it is a transport that ended under its outstanding
// requests (core §4.0, §6.12 connection_broken).
func (d *namedDialPeer) breakTransports() {
	d.mu.Lock()
	raws := append([]net.Conn(nil), d.raws...)
	d.mu.Unlock()
	for _, r := range raws {
		_ = r.Close()
	}
	d.breaks.Add(1)
}

func startNamedDialPeer() (*namedDialPeer, error) {
	kp, err := crypto.Generate()
	if err != nil {
		return nil, err
	}
	id, err := kp.IdentityEntity()
	if err != nil {
		return nil, err
	}
	d := &namedDialPeer{kp: kp, identity: id}
	p, err := peer.New(
		peer.WithIdentity(kp),
		peer.WithConnectionGrants(peer.OpenAccessGrants()),
		peer.WithSession(SessionMode),
		peer.WithHandler(conformance.PatternEcho, countingEcho{EchoHandler: conformance.NewEchoHandler(), d: d}),
		peer.WithWireHook("dial-named-peer", func(evt peer.WireEvent) {
			if evt.Direction != peer.WireInbound {
				return
			}
			d.frames.Add(1)
			if evt.RootType != types.TypeExecute {
				return
			}
			var env entity.Envelope
			if ecf.Decode(evt.FrameBytes, &env) != nil {
				d.executes.Add(1)
				return
			}
			ed, err := types.ExecuteDataFromEntity(env.Root)
			if err == nil && ed.Operation == "authenticate" {
				d.auths.Add(1)
				return
			}
			d.executes.Add(1)
			if err == nil && ed.Operation == "echo" && entity.ExtractHandlerPath(ed.URI) == conformance.PatternEcho {
				d.echoFrames.Add(1)
			}
		}),
	)
	if err != nil {
		return nil, fmt.Errorf("construct the harness peer: %w", err)
	}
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
	d.p, d.ln, d.addr, d.hexID = p, ln, ln.Addr().String(), types.PeerIdentityHashHex(h)
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			d.accepts.Add(1)
			d.mu.Lock()
			d.raws = append(d.raws, raw)
			d.mu.Unlock()
			go func() {
				c := p.ServeConn(raw)
				d.mu.Lock()
				d.conns = append(d.conns, c)
				d.mu.Unlock()
			}()
		}
	}()
	return d, nil
}

func (d *namedDialPeer) close() {
	d.ln.Close()
	d.p.Close()
}

func (d *namedDialPeer) counts() string {
	return fmt.Sprintf("accepted %d connection(s), read %d frame(s): %d authenticate, %d other EXECUTE (%d echo), %d echo run by its handler",
		d.accepts.Load(), d.frames.Load(), d.auths.Load(), d.executes.Load(), d.echoFrames.Load(), d.echoes.Load())
}

// dialOutcome is one dispatch-outbound answer, relayed or wrapped.
type dialOutcome struct {
	outerStatus int
	outerCode   string
	innerStatus int
	innerCode   string
}

func (o dialOutcome) String() string {
	if o.outerStatus != 200 {
		return fmt.Sprintf("outer %d %q", o.outerStatus, o.outerCode)
	}
	return fmt.Sprintf("outer 200, inner %d %q", o.innerStatus, o.innerCode)
}

// answered reports a sub-dispatch that came back 2xx: somebody answered it.
func (o dialOutcome) answered() bool {
	return o.outerStatus == 200 && o.innerStatus >= 200 && o.innerStatus < 300
}

// transportClass reports a refusal in the class go and rust answer for an
// establishment that failed: 502 or 503, relayed or wrapped.
func (o dialOutcome) transportClass() bool {
	five := func(s int) bool { return s == 502 || s == 503 }
	return five(o.outerStatus) || (o.outerStatus == 200 && five(o.innerStatus))
}

// dispatchEchoTo asks the target's dispatch-outbound to send one echo to b,
// under a credential b minted for the target and recorded as issued.
func (c *PeerClient) dispatchEchoTo(ctx context.Context, b *namedDialPeer) (dialOutcome, error) {
	var out dialOutcome
	resource := fmt.Sprintf("/%s/%s", b.p.PeerID(), conformance.PatternEcho)
	capEnt, _, sig, err := c.mintReentryCapBy([]string{"echo"}, func(g map[interface{}]interface{}) {
		g["resources"] = map[interface{}]interface{}{"include": []interface{}{resource}}
	}, b.kp, b.identity)
	if err != nil {
		return out, fmt.Errorf("mint the harness peer's credential for the target: %w", err)
	}
	if err := capability.RecordIssuance(b.p.Store(), b.p.LocationIndex().Set, capEnt); err != nil {
		return out, fmt.Errorf("the harness peer records its issuance: %w", err)
	}
	raws := make([]cbor.RawMessage, 0, 4)
	for _, v := range []interface{}{capEnt, b.identity, sig, map[string]interface{}{"value": "dial-named-peer"}} {
		raw, err := ecf.Encode(v)
		if err != nil {
			return out, err
		}
		raws = append(raws, cbor.RawMessage(raw))
	}
	paramsRaw, err := ecf.Encode(map[string]interface{}{
		"target":                 fmt.Sprintf("entity://%s/%s", b.p.PeerID(), conformance.PatternEcho),
		"operation":              "echo",
		"value":                  raws[3],
		"reentry_capability":     raws[0],
		"reentry_granters":       []cbor.RawMessage{raws[1]},
		"reentry_cap_signatures": []cbor.RawMessage{raws[2]},
	})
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
		return out, fmt.Errorf("send dispatch-outbound: %w", err)
	}
	rd, err := types.ExecuteResponseDataFromEntity(env.Root)
	if err != nil {
		return out, fmt.Errorf("decode dispatch-outbound response: %w", err)
	}
	out.outerStatus = int(rd.Status)
	if rd.Status != 200 {
		out.outerCode, _ = decodeResultErrorCode(rd)
		return out, nil
	}
	var outer entity.Entity
	if err := ecf.Decode(rd.Result, &outer); err != nil {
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

func runDialNamedPeerRow(ctx context.Context, r *CheckRunner, target *PeerClient) {
	r.Run(rowDialNamedPeer, func() CheckOutcome { return probeDialNamedPeer(ctx, target) })
}

func probeDialNamedPeer(ctx context.Context, target *PeerClient) CheckOutcome {
	if !target.HasConformanceHandlers(ctx) {
		return SkipCheck("target peer not run with --validate (system/validate/dispatch-outbound absent; the target dials only through it here)")
	}
	if !target.GrantsAllow("system/peer/transport/*") {
		return SkipCheck("connection grants do not allow writes under system/peer/transport/* — run with -identity framework-admin")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	var started []*namedDialPeer
	defer func() {
		for _, d := range started {
			d.close()
		}
	}()
	start := func() (*namedDialPeer, error) {
		d, err := startNamedDialPeer()
		if err == nil {
			started = append(started, d)
		}
		return d, err
	}
	publish := func(b *namedDialPeer, addr string) error {
		if _, err := target.TreePut(ctx, transportProfilePath(b.hexID), tcpProfileEntityFor(string(b.p.PeerID()), addr)); err != nil {
			return fmt.Errorf("publish the harness peer's transport profile on the target: %w", err)
		}
		return nil
	}

	// Control: B' at its own listener. It establishes that the profile the
	// validator writes and the credential the harness mints reach a
	// harness peer through dispatch-outbound, so the arm's refusal is
	// attributable to the identity at the address and nothing else.
	ctl, err := start()
	if err != nil {
		return FailCheck("harness: " + err.Error())
	}
	if err := publish(ctl, ctl.addr); err != nil {
		return FailCheck(err.Error())
	}
	co, err := target.dispatchEchoTo(ctx, ctl)
	if err != nil {
		return FailCheck("control: " + err.Error())
	}
	if !co.answered() || co.innerStatus != 200 || ctl.echoes.Load() != 1 {
		return FailCheck(fmt.Sprintf("control failed: with B's profile naming B's own listener, echo to B answered %s and B %s; want outer 200, inner 200 and one echo — without it the arm below is not attributable to who answers at the address", co, ctl.counts()))
	}

	// Arm: B's profile names C's listener.
	b, err := start()
	if err != nil {
		return FailCheck("harness: " + err.Error())
	}
	c, err := start()
	if err != nil {
		return FailCheck("harness: " + err.Error())
	}
	if err := publish(b, c.addr); err != nil {
		return FailCheck(err.Error())
	}
	o, err := target.dispatchEchoTo(ctx, b)
	if err != nil {
		return FailCheck("arm: " + err.Error())
	}
	// A frame that arrives at C after the answer is still a frame sent to C.
	deadline := time.Now().Add(dialNamedPeerWatch)
	for time.Now().Before(deadline) && c.frames.Load() == 0 {
		time.Sleep(25 * time.Millisecond)
	}

	if n := c.frames.Load(); n > 0 {
		return FailCheck(fmt.Sprintf("a dial that named B reached C's listener and went on: C %s (answer %s). §4.7: the initiator checks on the responder's first frame that the proof's peer_id is the peer it dialed, before it identifies itself, and any failure ends the session with no byte — so C reads nothing, not an authenticate and not the EXECUTE meant for B", c.counts(), o))
	}
	if c.accepts.Load() == 0 {
		return WarnCheck(fmt.Sprintf("INCONCLUSIVE: the target never dialed C's listener, the address its profile for B names (answer %s; B %s), so the dialing end was not driven", o, b.counts()))
	}
	if o.answered() {
		return FailCheck(fmt.Sprintf("the echo to B was answered %s, though the only address the target holds for B is C's listener and C read no frame (B %s)", o, b.counts()))
	}
	if !o.transportClass() {
		return WarnCheck(fmt.Sprintf("the dial ended at C's first frame (C %s) and the echo to B was refused, but %s — neither §4.7 nor §6.12 names a code for a failed establishment, and this is not the 502/503 transport class go and rust answer", c.counts(), o))
	}
	return PassCheck(fmt.Sprintf("a dial naming B that reached C's listener ended at C's first frame: C %s; echo to B answered %s. Control: B' at its own listener answered 200", c.counts(), o))
}
