package peer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync/atomic"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Core -I and NETWORK §10.4 (open_connection_only), in process at the
// outbound layer. A dial is counted as at the rows: an authenticate EXECUTE
// begun at B.

// authCounter counts the authenticate EXECUTEs a peer receives.
type authCounter struct{ n atomic.Int64 }

func (a *authCounter) hook(ev WireEvent) {
	if ev.Direction != WireInbound || ev.RootType != types.TypeExecute {
		return
	}
	var env entity.Envelope
	if ecf.Decode(ev.FrameBytes, &env) != nil {
		return
	}
	if ed, err := types.ExecuteDataFromEntity(env.Root); err == nil && ed.Operation == "authenticate" {
		a.n.Add(1)
	}
}

func treeGet(t *testing.T, to crypto.PeerID) (string, entity.Entity, *types.ResourceTarget) {
	t.Helper()
	req, res, err := tree.CreateGetRequest("system/type/system/peer", "entity")
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("entity://%s/system/tree", to), req, res
}

func statusHash(p *Peer, remote crypto.PeerID) (hash.Hash, bool) {
	rh, err := types.ComputePeerIdentityHashFromPeerID(remote)
	if err != nil {
		return hash.Hash{}, false
	}
	return p.LocationIndex().Get(types.PeerStatusPath(string(p.PeerID()), rh))
}

// TestOpenConnectionOnly_NoSessionDialsNothing is NET-OPEN-ONLY-1's kernel
// half and I-1's refusal: A knows B's listener and holds no session with it.
// A marked dispatch answers 503 no_open_connection, B counts no handshake,
// and A's peer status for B is unchanged (the refusal observes nothing).
// Control: the same dispatch unmarked dials, and B counts one.
func TestOpenConnectionOnly_NoSessionDialsNothing(t *testing.T) {
	var atB authCounter
	b := startPeer(t, WithWireHook("count", atB.hook))
	a := startPeer(t, WithRemotePeer(b.PeerID(), b.Addr().String()))
	uri, req, res := treeGet(t, b.PeerID())

	before, hadBefore := statusHash(a, b.PeerID())
	resp, err := a.remoteExecute(handler.ContextOpenConnectionOnly(context.Background()), uri, "get", req, res)
	if err != nil {
		t.Fatalf("marked dispatch: %v, want a 503 answer", err)
	}
	if code := errorCode(t, resp); resp.Status != 503 || code != "no_open_connection" {
		t.Fatalf("marked dispatch with no session: %d %q, want 503 no_open_connection", resp.Status, code)
	}
	if n := atB.n.Load(); n != 0 {
		t.Fatalf("B counted %d handshakes from a marked dispatch, want 0", n)
	}
	if after, has := statusHash(a, b.PeerID()); has != hadBefore || after != before {
		t.Fatal("the refusal wrote A's peer status for B; it observes nothing (NETWORK §10.4)")
	}

	// Control: unmarked, A dials.
	resp, err = a.remoteExecute(context.Background(), uri, "get", req, res)
	if err != nil || resp.Status != 200 {
		t.Fatalf("control, unmarked: %v %v", resp, err)
	}
	if n := atB.n.Load(); n != 1 {
		t.Fatalf("control: B counted %d handshakes, want 1 (the count would have seen a dial)", n)
	}

	// I-2 / NET-OPEN-ONLY-4(a): now that a session A dialed is open, the
	// marked dispatch rides it and B counts nothing new.
	resp, err = a.remoteExecute(handler.ContextOpenConnectionOnly(context.Background()), uri, "get", req, res)
	if err != nil || resp.Status != 200 {
		t.Fatalf("marked dispatch over the open session: %v %v, want 200", resp, err)
	}
	if n := atB.n.Load(); n != 1 {
		t.Fatalf("a marked dispatch over an open session: B counted %d handshakes, want still 1", n)
	}
}

// TestOpenConnectionOnly_TheTargetsSessionCarriesIt is NET-OPEN-ONLY-4(b):
// B dialed A, and A dialed nothing. A marked dispatch from A to B is
// answered over B's own session, and B counts no handshake from A, even
// though A knows B's listener: under the mark, reusing the accepted
// full-duplex session is a MUST (§10.4).
//
// Both peers run sessions, as every go CLI does. B's authenticate carries
// its §4.4 grant for A, A holds it (S-4), and A presents it over B's
// session, so B answers 200. On the library's pre-session path the dialer
// sends no grant and B refuses A's request on authority; this row was
// measured there until 2026-12-08 and reported that refusal as the row's
// outcome.
func TestOpenConnectionOnly_TheTargetsSessionCarriesIt(t *testing.T) {
	var atB authCounter
	a := startPeer(t, WithSession(true))
	b := startPeer(t, WithSession(true), WithWireHook("count", atB.hook), WithRemotePeer(a.PeerID(), a.Addr().String()))
	if err := a.RegisterRemote(b.PeerID(), b.Addr().String()); err != nil {
		t.Fatal(err)
	}

	uriA, reqA, resA := treeGet(t, a.PeerID())
	if resp, err := b.remoteExecute(context.Background(), uriA, "get", reqA, resA); err != nil || resp.Status != 200 {
		t.Fatalf("B dials A: %v %v", resp, err)
	}
	in := a.inboundForReentry(b.PeerID())
	if in == nil {
		t.Fatal("A holds no accepted session from B")
	}
	if _, _, ok := in.OriginatingCapability(); !ok {
		t.Fatal("A holds no grant from B on B's session: B's authenticate carried none, or A dropped it (§4.4, S-4)")
	}

	uri, req, res := treeGet(t, b.PeerID())
	resp, err := a.remoteExecute(handler.ContextOpenConnectionOnly(context.Background()), uri, "get", req, res)
	if err != nil {
		t.Fatalf("marked dispatch with only B's session open: %v, want answered by B over it", err)
	}
	if resp.Status != 200 {
		t.Fatalf("marked dispatch with only B's session open: %d %q, want B's 200 under the grant B sent in its authenticate (§10.4 MUST, §4.4)", resp.Status, errorCode(t, resp))
	}
	if n := atB.n.Load(); n != 0 {
		t.Fatalf("B counted %d handshakes from A, want 0: the marked dispatch must ride B's session", n)
	}
}

// deadEndpoint is a session believed active whose stream was severed without
// a close reaching this end: its next send fails.
type deadEndpoint struct{}

func (deadEndpoint) Execute(context.Context, string, string, entity.Entity, *types.ResourceTarget, ...*protocol.AsyncDelivery) (entity.Envelope, error) {
	return entity.Envelope{}, io.ErrUnexpectedEOF
}
func (deadEndpoint) Close() error   { return nil }
func (deadEndpoint) IsClosed() bool { return false }

// TestOpenConnectionOnly_ATransportErrorStillDemotes is NET-OPEN-ONLY-2's
// kernel half: A holds a pooled session to B whose stream is severed and A
// has not observed it; B's listener stays reachable. A marked dispatch
// demotes B to suspect (transport-error) exactly as an unmarked one would,
// the redispatch keeps the mark and refuses 503 no_open_connection, and B
// counts no handshake.
func TestOpenConnectionOnly_ATransportErrorStillDemotes(t *testing.T) {
	var atB authCounter
	b := startPeer(t, WithWireHook("count", atB.hook))
	a := startPeer(t, WithRemotePeer(b.PeerID(), b.Addr().String()))
	a.remote.mu.Lock()
	a.remote.conns[b.PeerID()] = deadEndpoint{}
	a.remote.mu.Unlock()

	uri, req, res := treeGet(t, b.PeerID())
	resp, err := a.remoteExecute(handler.ContextOpenConnectionOnly(context.Background()), uri, "get", req, res)
	if err != nil {
		t.Fatalf("marked dispatch over a severed session: %v, want the redispatch's 503", err)
	}
	if code := errorCode(t, resp); resp.Status != 503 || code != "no_open_connection" {
		t.Fatalf("marked dispatch over a severed session: %d %q, want 503 no_open_connection", resp.Status, code)
	}
	if n := atB.n.Load(); n != 0 {
		t.Fatalf("B counted %d handshakes, want 0: the redispatch must keep the mark", n)
	}
	h, ok := statusHash(a, b.PeerID())
	if !ok {
		t.Fatal("no peer status written for B: the transport error must still demote (Amendment 12 §A1)")
	}
	ent, _ := a.Store().Get(h)
	sd, derr := types.PeerStatusDataFromEntity(ent)
	if derr != nil || sd.Status != types.PeerStatusSuspect || sd.Reason != types.PeerStatusReasonTransportError {
		t.Fatalf("B's status after the transport error: %+v %v, want suspect / transport-error", sd, derr)
	}
}

// TestOpenConnectionOnly_TheFloorDialsNothing: Connect and ConnectWebSocket
// refuse under the mark, beneath every outbound road.
func TestOpenConnectionOnly_TheFloorDialsNothing(t *testing.T) {
	var atB authCounter
	b := startPeer(t, WithWireHook("count", atB.hook))
	a := startPeer(t)
	ctx := handler.ContextOpenConnectionOnly(context.Background())
	if _, err := a.Connect(ctx, b.Addr().String()); !errors.Is(err, ErrNoOpenConnection) {
		t.Fatalf("Connect under the mark: %v, want ErrNoOpenConnection", err)
	}
	if _, err := a.ConnectWebSocket(ctx, "ws://"+b.Addr().String()); !errors.Is(err, ErrNoOpenConnection) {
		t.Fatalf("ConnectWebSocket under the mark: %v, want ErrNoOpenConnection", err)
	}
	if err := a.EnsureConnected(ctx, b.PeerID()); !errors.Is(err, ErrNoOpenConnection) {
		t.Fatalf("EnsureConnected under the mark: %v, want ErrNoOpenConnection", err)
	}
	if n := atB.n.Load(); n != 0 {
		t.Fatalf("B counted %d handshakes, want 0", n)
	}
}

func errorCode(t *testing.T, resp *handler.Response) string {
	t.Helper()
	if resp == nil || resp.Result.Type == "" {
		return ""
	}
	ed, err := types.ErrorDataFromEntity(resp.Result)
	if err != nil {
		return ""
	}
	return ed.Code
}

// markProbe records what a handler at B sees of the caller's mark.
type markProbe struct {
	seen, ctxSeen atomic.Bool
	calls         atomic.Int64
}

func (m *markProbe) Name() string { return "oco-probe" }
func (m *markProbe) Handle(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	m.calls.Add(1)
	if req.Context != nil && req.Context.OpenConnectionOnly {
		m.seen.Store(true)
	}
	if handler.OpenConnectionOnlyFrom(ctx) {
		m.ctxSeen.Store(true)
	}
	return &handler.Response{Status: 200}, nil
}

// TestOpenConnectionOnly_TheMarkIsNotOnTheWire is I-3 / NET-OPEN-ONLY-5 at
// its root: A's marked dispatch reaches a handler at B over an open session,
// and B's handler runs in a context without the mark, so what B dispatches
// onward is B's own (it may dial). The request is answered, so the probe ran.
func TestOpenConnectionOnly_TheMarkIsNotOnTheWire(t *testing.T) {
	probe := &markProbe{}
	b := startPeer(t, WithHandler("app/oco-probe", probe))
	a := startPeer(t, WithRemotePeer(b.PeerID(), b.Addr().String()))
	uri := fmt.Sprintf("entity://%s/app/oco-probe", b.PeerID())
	params, _ := entity.NewEntity("primitive/any", []byte{0xf6})

	// Open the session unmarked, then send marked over it.
	if resp, err := a.remoteExecute(context.Background(), uri, "probe", params, nil); err != nil || resp.Status != 200 {
		t.Fatalf("unmarked: %v %v", resp, err)
	}
	resp, err := a.remoteExecute(handler.ContextOpenConnectionOnly(context.Background()), uri, "probe", params, nil)
	if err != nil || resp.Status != 200 {
		t.Fatalf("marked over the open session: %v %v", resp, err)
	}
	if probe.calls.Load() != 2 {
		t.Fatalf("B's handler ran %d times, want 2", probe.calls.Load())
	}
	if probe.seen.Load() || probe.ctxSeen.Load() {
		t.Fatal("B's handler saw open_connection_only: the mark reached the wire (core -I I1: an inbound EXECUTE starts a context without it)")
	}
}
