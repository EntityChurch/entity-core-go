package peer

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// The dial-only option (go's SDK feature; core/handler's package doc), in
// process at the outbound layer and through the dispatcher. A dial is counted
// as an authenticate EXECUTE begun at B (authCounter, failed_send_test.go); a
// request reaching B is counted by a dispatch hook at B.

func marked() context.Context { return handler.ContextOpenConnectionOnly(context.Background()) }

// treeGets counts the system/tree get dispatches a peer runs.
type treeGets struct{ n atomic.Int64 }

func (g *treeGets) hook(ev handler.DispatchEvent) {
	if ev.Phase == handler.DispatchEntry && ev.Operation == "get" && strings.HasSuffix(ev.TargetURI, "/system/tree") {
		g.n.Add(1)
	}
}

func errCode(resp *handler.Response) string {
	if resp == nil || resp.Result.Type == "" {
		return ""
	}
	ed, err := types.ErrorDataFromEntity(resp.Result)
	if err != nil {
		return ""
	}
	return ed.Code
}

func wantNoOpenConnection(t *testing.T, what string, resp *handler.Response, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v, want a 503 no_open_connection answer", what, err)
	}
	if resp == nil || resp.Status != 503 || errCode(resp) != handler.CodeNoOpenConnection {
		var st uint
		if resp != nil {
			st = resp.Status
		}
		t.Fatalf("%s: %d %q, want 503 %s", what, st, errCode(resp), handler.CodeNoOpenConnection)
	}
}

// Test 1. Marked, with a session open (A dialed B): the dispatch is served over
// it, and B counts no new handshake.
// Mutation: establishRemote's dial-only branch returns ErrNoOpenConnection
// without consulting openSessionTo → 503, red.
func TestDialOnly_AnOpenSessionCarriesIt(t *testing.T) {
	var atB authCounter
	var gets treeGets
	b := startPeer(t, WithWireHook("count", atB.hook), WithDispatchHook("gets", gets.hook))
	a := startPeer(t, WithRemotePeer(b.PeerID(), b.Addr().String()))
	uri, req, res := treeGet(t, b.PeerID())

	if resp, err := a.remoteExecute(context.Background(), uri, "get", req, res); err != nil || resp.Status != 200 {
		t.Fatalf("A dials B: %v %v", resp, err)
	}
	if n := atB.n.Load(); n != 1 {
		t.Fatalf("B counted %d handshakes for A's dial, want 1: without it the count below is not evidence", n)
	}
	resp, err := a.remoteExecute(marked(), uri, "get", req, res)
	if err != nil || resp.Status != 200 {
		t.Fatalf("marked dispatch over the open session: %v %v, want 200", resp, err)
	}
	if n := atB.n.Load(); n != 1 {
		t.Fatalf("a marked dispatch over an open session: B counted %d handshakes, want still 1", n)
	}
	if n := gets.n.Load(); n != 2 {
		t.Fatalf("B ran %d gets, want 2: the marked one reached it over the open session", n)
	}
}

// Test 2. Marked, no session: 503 no_open_connection, B counts no handshake,
// nothing reaches B, and A's peer status for B is untouched. Every outbound
// road refuses the same way: the dispatch, the public RemoteExecute and
// RemoteExecuteWithIncluded, the raw-frame relay hop, HeldGrant and
// EnsureConnected.
// Mutation: delete the dial-only branch in establishRemote → A dials, B counts
// one, red. (The floor in Connect would still refuse, but as an untyped dial
// failure, not 503 no_open_connection: also red.)
func TestDialOnly_NoSessionIsRefusedAndDialsNothing(t *testing.T) {
	var atB authCounter
	var gets treeGets
	b := startPeer(t, WithWireHook("count", atB.hook), WithDispatchHook("gets", gets.hook))
	a := startPeer(t, WithRemotePeer(b.PeerID(), b.Addr().String()))
	uri, req, res := treeGet(t, b.PeerID())

	before, hadBefore := statusHash(a, b.PeerID())

	resp, err := a.remoteExecute(marked(), uri, "get", req, res)
	wantNoOpenConnection(t, "marked dispatch, no session", resp, err)
	resp, err = a.RemoteExecute(marked(), uri, "get", req, res)
	wantNoOpenConnection(t, "marked RemoteExecute, no session", resp, err)
	resp, err = a.RemoteExecuteWithIncluded(marked(), uri, "get", req, res, nil)
	wantNoOpenConnection(t, "marked RemoteExecuteWithIncluded, no session", resp, err)
	if err := a.SendRawFrameTo(marked(), b.PeerID(), []byte{0xf6}); !errors.Is(err, ErrNoOpenConnection) {
		t.Fatalf("marked SendRawFrameTo: %v, want ErrNoOpenConnection", err)
	}
	if _, _, err := a.HeldGrant(marked(), b.PeerID()); !errors.Is(err, ErrNoOpenConnection) {
		t.Fatalf("marked HeldGrant: %v, want ErrNoOpenConnection", err)
	}
	if err := a.EnsureConnected(marked(), b.PeerID()); !errors.Is(err, ErrNoOpenConnection) {
		t.Fatalf("marked EnsureConnected: %v, want ErrNoOpenConnection", err)
	}

	time.Sleep(200 * time.Millisecond)
	if n := atB.n.Load(); n != 0 {
		t.Fatalf("B counted %d handshakes from marked dispatches, want 0", n)
	}
	if n := gets.n.Load(); n != 0 {
		t.Fatalf("B ran %d gets from marked dispatches, want 0", n)
	}
	if after, has := statusHash(a, b.PeerID()); has != hadBefore || after != before {
		t.Fatal("the refusal wrote A's peer status for B; it learned nothing about B")
	}
}

// Test 2, the ladder's other rungs: a target with no transport profile, so an
// unmarked dispatch consults the §10.3 live-establishment seam and then §10.2's
// store-and-forward seam. A marked one consults neither.
// Mutation: drop the ErrNoOpenConnection arm in remoteExecute → the fallback is
// consulted, red; drop the dial-only branch in establishRemote → the seam is
// consulted, red.
func TestDialOnly_NoSeamAndNoStoreAndForward(t *testing.T) {
	var seam, fallback atomic.Int64
	a := startPeer(t)
	a.SetLiveEstablish(func(ctx context.Context, _ crypto.PeerID) (*Connection, error) {
		seam.Add(1)
		return nil, nil
	})
	a.SetDispatchFallback(func(ctx context.Context, _ crypto.PeerID, _, _ string, _ entity.Entity, _ *types.ResourceTarget) (*handler.Response, bool, error) {
		fallback.Add(1)
		return nil, false, nil
	})
	unknown, _ := crypto.Generate()
	uri, req, res := treeGet(t, unknown.PeerID())

	resp, err := a.remoteExecute(marked(), uri, "get", req, res)
	wantNoOpenConnection(t, "marked dispatch to a peer with no profile", resp, err)
	if s, f := seam.Load(), fallback.Load(); s != 0 || f != 0 {
		t.Fatalf("a marked dispatch consulted the live seam %d and store-and-forward %d times, want 0 and 0", s, f)
	}

	// Control: unmarked, both are consulted, so the zeroes above are evidence.
	if _, err := a.remoteExecute(context.Background(), uri, "get", req, res); err == nil {
		t.Fatal("control: an unmarked dispatch to a peer with no profile succeeded")
	}
	if s, f := seam.Load(), fallback.Load(); s != 1 || f != 1 {
		t.Fatalf("control: the seam was consulted %d and store-and-forward %d times, want 1 and 1", s, f)
	}
}

// Test 2, no coalescing: an establishment another dispatch started is in
// flight. A marked dispatch does not wait on it; it is refused at once.
// Mutation: delete the dial-only branch in establishRemote → the marked
// dispatch waits on the gate until its deadline, red.
func TestDialOnly_DoesNotWaitOnAnotherDispatchsEstablishment(t *testing.T) {
	b := startPeer(t)
	a := startPeer(t, WithRemotePeer(b.PeerID(), b.Addr().String()))
	uri, req, res := treeGet(t, b.PeerID())

	_, gate, leader := a.enterDialGate(b.PeerID())
	if !leader {
		t.Fatal("harness: could not hold the dial gate")
	}
	defer a.leaveDialGate(b.PeerID(), gate, nil, errors.New("test: released"))

	ctx, cancel := context.WithTimeout(marked(), 2*time.Second)
	defer cancel()
	start := time.Now()
	resp, err := a.remoteExecute(ctx, uri, "get", req, res)
	wantNoOpenConnection(t, "marked dispatch while another establishment is in flight", resp, err)
	if d := time.Since(start); d > time.Second {
		t.Fatalf("the marked dispatch took %s: it waited on the in-flight establishment", d)
	}
}

// Test 5. The race: the session is open when the marked dispatch selects it,
// and its stream is severed under the request. The dispatch answers the
// transport's code, never no_open_connection (a frame was sent); nothing
// resends it or dials again, and the seam writes suspect / transport-error, as
// for an unmarked one (failed_send_test.go).
// Mutation: on a transport error under the mark, redispatch once through
// establishRemote → 503 no_open_connection (the evicted session is gone), red.
func TestDialOnly_AFailedSendAnswersTheTransportsCode(t *testing.T) {
	var atB authCounter
	b := startPeer(t, WithSession(true), WithWireHook("count", atB.hook))
	px := startSeveringProxy(t, b.Addr().String())
	a := startPeer(t, WithSession(true), WithRemotePeer(b.PeerID(), px.addr()))
	uri, req, res := treeGet(t, b.PeerID())

	if resp, err := a.remoteExecute(context.Background(), uri, "get", req, res); err != nil || resp.Status != 200 {
		t.Fatalf("A dials B: %v %v", resp, err)
	}
	if n := atB.n.Load(); n != 1 {
		t.Fatalf("B counted %d handshakes for A's dial, want 1", n)
	}

	px.armed.Store(true)
	ctx, cancel := context.WithTimeout(marked(), 10*time.Second)
	defer cancel()
	resp, err := a.remoteExecute(ctx, uri, "get", req, res)
	if px.cuts.Load() == 0 {
		t.Fatal("harness: the proxy cut nothing, so no send failed")
	}
	if resp != nil {
		t.Fatalf("a marked send severed under the request was answered %d %q, want the transport's code, never no_open_connection: a frame was sent", resp.Status, errCode(resp))
	}
	code, ok := handler.TransportErrorCode(err)
	if !ok || (code != handler.CodeConnectionBroken && code != handler.CodeRecvTimeout) {
		t.Fatalf("a marked send severed under the request failed with %v, want connection_broken or recv_timeout", err)
	}
	if errors.Is(err, ErrNoOpenConnection) {
		t.Fatalf("a failed marked send carries ErrNoOpenConnection: %v", err)
	}
	time.Sleep(failedSendQuiet)
	if n := atB.n.Load(); n != 1 {
		t.Fatalf("B counted %d handshakes after the failed marked send, want still 1: nothing redials", n)
	}
	h, ok := statusHash(a, b.PeerID())
	if !ok {
		t.Fatal("no peer status for B: the failed send must demote, marked or not")
	}
	ent, _ := a.Store().Get(h)
	sd, derr := types.PeerStatusDataFromEntity(ent)
	if derr != nil || sd.Status != types.PeerStatusSuspect || sd.Reason != types.PeerStatusReasonTransportError {
		t.Fatalf("B's status after the failed marked send: %+v %v, want suspect / transport-error", sd, derr)
	}
}

// Test 5, the resend half: B also holds a session it opened to A, which the
// mark may use. A's marked send over A's own session is severed before any byte
// reaches B; it is not resent over B's session either.
// Mutation: as above (a redispatch finds B's session and runs the get at B), red.
func TestDialOnly_AFailedSendIsNotResentOverTheTargetsSession(t *testing.T) {
	var gets treeGets
	b := startPeer(t, WithSession(true), WithDispatchHook("count", gets.hook))
	px := startSeveringProxy(t, b.Addr().String())
	a := startPeer(t, WithSession(true), WithRemotePeer(b.PeerID(), px.addr()))
	uri, req, res := treeGet(t, b.PeerID())

	if resp, err := a.remoteExecute(context.Background(), uri, "get", req, res); err != nil || resp.Status != 200 {
		t.Fatalf("A dials B: %v %v", resp, err)
	}
	if err := b.RegisterRemote(a.PeerID(), a.Addr().String()); err != nil {
		t.Fatal(err)
	}
	if err := b.EnsureConnected(context.Background(), a.PeerID()); err != nil {
		t.Fatalf("B dials A: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for a.inboundForReentry(b.PeerID()) == nil {
		if time.Now().After(deadline) {
			t.Fatal("harness: A holds no session B opened, so the resend this test looks for has no road")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if n := gets.n.Load(); n != 1 {
		t.Fatalf("B dispatched %d gets before the cut, want 1", n)
	}

	px.armed.Store(true)
	ctx, cancel := context.WithTimeout(marked(), 10*time.Second)
	defer cancel()
	resp, err := a.remoteExecute(ctx, uri, "get", req, res)
	if px.cuts.Load() == 0 {
		t.Fatal("harness: the proxy cut nothing, so no send failed")
	}
	if resp != nil {
		t.Fatalf("a severed marked send was answered %d %q: it was resent", resp.Status, errCode(resp))
	}
	if code, ok := handler.TransportErrorCode(err); !ok || (code != handler.CodeConnectionBroken && code != handler.CodeRecvTimeout) {
		t.Fatalf("a severed marked send failed with %v, want connection_broken or recv_timeout", err)
	}
	time.Sleep(failedSendQuiet)
	if n := gets.n.Load(); n != 1 {
		t.Fatalf("B dispatched %d gets, want still 1: the failed marked send was resent", n)
	}
}

// Test 6. Unmarked: unchanged. A dials B and is served.
// Mutation: make the dial-only branch unconditional → 503, red.
func TestDialOnly_UnmarkedDialsAsBefore(t *testing.T) {
	var atB authCounter
	b := startPeer(t, WithWireHook("count", atB.hook))
	a := startPeer(t, WithRemotePeer(b.PeerID(), b.Addr().String()))
	uri, req, res := treeGet(t, b.PeerID())
	resp, err := a.remoteExecute(context.Background(), uri, "get", req, res)
	if err != nil || resp.Status != 200 {
		t.Fatalf("unmarked dispatch: %v %v, want 200", resp, err)
	}
	if n := atB.n.Load(); n != 1 {
		t.Fatalf("unmarked dispatch: B counted %d handshakes, want 1", n)
	}
}

// Test 7. A full-duplex session the target opened counts as open: B dialed A,
// A dialed nothing, and A knows B's listener. A's marked dispatch is answered
// by B over B's own session, and B counts no handshake from A.
// Mutation: openSessionTo consults only the pool → 503, red.
func TestDialOnly_TheTargetsSessionCounts(t *testing.T) {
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
		t.Fatal("A holds no grant from B on B's session (§4.4, S-4)")
	}

	uri, req, res := treeGet(t, b.PeerID())
	resp, err := a.remoteExecute(marked(), uri, "get", req, res)
	if err != nil || resp.Status != 200 {
		t.Fatalf("marked dispatch with only B's session open: %v %v (%q), want B's 200 over it", resp, err, errCode(resp))
	}
	if n := atB.n.Load(); n != 0 {
		t.Fatalf("B counted %d handshakes from A, want 0: the marked dispatch must ride B's session", n)
	}
}

// A draining session is not open: it admits no new request. Marked → refused;
// once it is not draining, marked → served over it.
// Mutation: endpointActive ignores draining → the first arm is sent, red.
func TestDialOnly_ADrainingSessionIsNotOpen(t *testing.T) {
	var atB authCounter
	b := startPeer(t, WithWireHook("count", atB.hook))
	a := startPeer(t, WithRemotePeer(b.PeerID(), b.Addr().String()))
	uri, req, res := treeGet(t, b.PeerID())
	if resp, err := a.remoteExecute(context.Background(), uri, "get", req, res); err != nil || resp.Status != 200 {
		t.Fatalf("A dials B: %v %v", resp, err)
	}
	conn, ok := a.pooledRemote(b.PeerID()).(*Connection)
	if !ok {
		t.Fatal("harness: A pooled no *Connection to B")
	}
	conn.draining.Store(true)
	resp, err := a.remoteExecute(marked(), uri, "get", req, res)
	conn.draining.Store(false)
	wantNoOpenConnection(t, "marked dispatch over a draining session", resp, err)
	if resp, err := a.remoteExecute(marked(), uri, "get", req, res); err != nil || resp.Status != 200 {
		t.Fatalf("control: marked dispatch over the session once not draining: %v %v", resp, err)
	}
	if n := atB.n.Load(); n != 1 {
		t.Fatalf("B counted %d handshakes, want 1", n)
	}
}

// The floor: the dials themselves refuse under the mark, beneath the funnel.
// Mutation: delete the guard in Connect (or ConnectWebSocket, DiscoveryDial) →
// it dials and B counts a handshake, red.
func TestDialOnly_TheFloorDialsNothing(t *testing.T) {
	var atB authCounter
	b := startPeer(t, WithWireHook("count", atB.hook))
	a := startPeer(t)
	if _, err := a.Connect(marked(), b.Addr().String()); !errors.Is(err, ErrNoOpenConnection) {
		t.Fatalf("Connect under the mark: %v, want ErrNoOpenConnection", err)
	}
	if _, err := a.ConnectWebSocket(marked(), "ws://"+b.Addr().String()); !errors.Is(err, ErrNoOpenConnection) {
		t.Fatalf("ConnectWebSocket under the mark: %v, want ErrNoOpenConnection", err)
	}
	if _, _, err := a.DiscoveryDial(marked(), b.Addr().String(), func(crypto.PeerID) bool { return true }); !errors.Is(err, ErrNoOpenConnection) {
		t.Fatalf("DiscoveryDial under the mark: %v, want ErrNoOpenConnection", err)
	}
	var seam atomic.Int64
	a.SetLiveEstablish(func(context.Context, crypto.PeerID) (*Connection, error) { seam.Add(1); return nil, nil })
	if ep := a.tryEstablishLive(marked(), b.PeerID()); ep != nil || seam.Load() != 0 {
		t.Fatalf("tryEstablishLive under the mark consulted the seam %d times, want 0", seam.Load())
	}
	time.Sleep(100 * time.Millisecond)
	if n := atB.n.Load(); n != 0 {
		t.Fatalf("B counted %d handshakes, want 0", n)
	}
}

// markProbe records what a handler at B sees of A's mark.
type markProbe struct {
	seen  atomic.Bool
	calls atomic.Int64
}

func (m *markProbe) Name() string { return "dial-only-probe" }
func (m *markProbe) Handle(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	m.calls.Add(1)
	if req.Context.OpenConnectionOnly() || handler.OpenConnectionOnlyFrom(ctx) {
		m.seen.Store(true)
	}
	return &handler.Response{Status: 200}, nil
}

// Never on the wire: A's marked dispatch reaches a handler at B over an open
// session, and B's handler runs without the mark, so what B dispatches onward
// is B's own.
// Mutation: B's dispatcher marks every wire hctx → seen, red.
func TestDialOnly_TheMarkIsNotOnTheWire(t *testing.T) {
	probe := &markProbe{}
	b := startPeer(t, WithHandler("app/dial-only-probe", probe))
	a := startPeer(t, WithRemotePeer(b.PeerID(), b.Addr().String()))
	uri := fmt.Sprintf("entity://%s/app/dial-only-probe", b.PeerID())
	params, _ := entity.NewEntity("primitive/any", []byte{0xf6})
	if resp, err := a.remoteExecute(context.Background(), uri, "probe", params, nil); err != nil || resp.Status != 200 {
		t.Fatalf("unmarked: %v %v", resp, err)
	}
	if resp, err := a.remoteExecute(marked(), uri, "probe", params, nil); err != nil || resp.Status != 200 {
		t.Fatalf("marked over the open session: %v %v", resp, err)
	}
	if probe.calls.Load() != 2 {
		t.Fatalf("B's handler ran %d times, want 2", probe.calls.Load())
	}
	if probe.seen.Load() {
		t.Fatal("B's handler saw the dial-only mark: it reached the wire")
	}
}

// remoteReader is a local handler that itself reads from a remote peer: one
// system/tree get at target, sub-dispatched under context.Background(), the
// way a handler that keeps no ctx does (ext/compute does). Its grant covers
// the remote read.
type remoteReader struct {
	target crypto.PeerID
	useCtx bool // sub-dispatch under the ctx Handle received instead
}

func (h *remoteReader) Name() string { return "remote-reader" }
func (h *remoteReader) Manifest() types.HandlerManifestData {
	return types.HandlerManifestData{
		Pattern:       "app/remote-reader",
		Name:          "remote-reader",
		Operations:    map[string]types.HandlerOperationSpec{"read": {}},
		InternalScope: openScope(),
	}
}
func (h *remoteReader) RegisterTypes(r *types.TypeRegistry) {}
func (h *remoteReader) Handle(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	getReq, getRes, err := tree.CreateGetRequest("system/type/system/peer", "entity")
	if err != nil {
		return nil, err
	}
	sub := context.Background()
	if h.useCtx {
		sub = ctx
	}
	return req.Context.Execute(sub, fmt.Sprintf("entity://%s/system/tree", h.target), "get", getReq, handler.WithResource(getRes))
}

func openScope() []types.GrantEntry {
	return []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"*"}},
		Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
		Peers:      &types.CapabilityScope{Include: []string{"*"}},
	}}
}

// Test 3. Inheritance: an SDK caller's dial-only dispatch reaches a local
// handler, and that handler's own remote read is refused without dialing,
// though the handler passed context.Background(). This is the dial the
// caller never sees, which an app-level check before the top-level dispatch
// cannot reach. Control: unmarked, the same read dials B and is served.
// Mutation: in makeLocalExecute, compute openOnly from the ctx alone (drop
// callerCtx.OpenConnectionOnly() and parentCtx) → the inner read dials, red
// on the Background arm; drop the ctx re-mark → red on both.
func TestDialOnly_ASubDispatchInheritsTheMark(t *testing.T) {
	for _, useCtx := range []bool{false, true} {
		t.Run(fmt.Sprintf("handler passes its ctx=%v", useCtx), func(t *testing.T) {
			var atB authCounter
			var gets treeGets
			b := startPeer(t, WithWireHook("count", atB.hook), WithDispatchHook("gets", gets.hook))
			reader := &remoteReader{target: b.PeerID(), useCtx: useCtx}
			a := startPeer(t, WithRemotePeer(b.PeerID(), b.Addr().String()), WithHandler("app/remote-reader", reader))
			entry := openEntryCap(t, a)
			call := func(ctx context.Context) (*handler.Response, error) {
				return a.Dispatcher().DispatchLocalExecute(ctx, protocol.LocalExecuteRequest{
					URI: "app/remote-reader", Operation: "read", Params: entity.Entity{}, CallerCapability: entry,
				})
			}

			resp, err := call(marked())
			wantNoOpenConnection(t, "the handler's inner remote read under a marked dispatch", resp, err)
			time.Sleep(100 * time.Millisecond)
			if n := atB.n.Load(); n != 0 {
				t.Fatalf("B counted %d handshakes: the handler's inner read dialed under the mark", n)
			}
			if n := gets.n.Load(); n != 0 {
				t.Fatalf("B ran %d gets under the mark, want 0", n)
			}

			resp, err = call(context.Background())
			if err != nil || resp.Status != 200 {
				t.Fatalf("control, unmarked: %v %v (%q), want 200", resp, err, errCode(resp))
			}
			if n := atB.n.Load(); n != 1 {
				t.Fatalf("control: B counted %d handshakes, want 1", n)
			}
		})
	}
}

// twoReads is a handler, called unmarked, that sub-dispatches app/remote-reader
// twice: first with WithOpenConnectionOnly(), then without.
type twoReads struct {
	first, second *handler.Response
}

func (h *twoReads) Name() string { return "two-reads" }
func (h *twoReads) Manifest() types.HandlerManifestData {
	return types.HandlerManifestData{
		Pattern:       "app/two-reads",
		Name:          "two-reads",
		Operations:    map[string]types.HandlerOperationSpec{"run": {}},
		InternalScope: openScope(),
	}
}
func (h *twoReads) RegisterTypes(r *types.TypeRegistry) {}
func (h *twoReads) Handle(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	var err error
	if h.first, err = req.Context.Execute(ctx, "app/remote-reader", "read", entity.Entity{}, handler.WithOpenConnectionOnly()); err != nil {
		return nil, err
	}
	if req.Context.OpenConnectionOnly() || handler.OpenConnectionOnlyFrom(ctx) {
		return nil, errors.New("the option on one sub-request marked the handler that added it")
	}
	if h.second, err = req.Context.Execute(ctx, "app/remote-reader", "read", entity.Entity{}); err != nil {
		return nil, err
	}
	return &handler.Response{Status: 200}, nil
}

// Test 4. A handler adds WithOpenConnectionOnly() to one sub-request: that
// sub-request and its descendant (app/remote-reader's own remote read) are
// marked and refused; the handler's next sub-request is not marked and dials.
// Mutation: WithOpenConnectionOnly sets nothing → the first read dials and is
// served, red; the dispatcher marks the caller's context instead of the
// child's → the second read is refused, red.
func TestDialOnly_TheOptionMarksOneSubRequestAndItsDescendants(t *testing.T) {
	var atB authCounter
	b := startPeer(t, WithWireHook("count", atB.hook))
	reader := &remoteReader{target: b.PeerID()}
	top := &twoReads{}
	a := startPeer(t, WithRemotePeer(b.PeerID(), b.Addr().String()),
		WithHandler("app/remote-reader", reader), WithHandler("app/two-reads", top))
	resp, err := a.Dispatcher().DispatchLocalExecute(context.Background(), protocol.LocalExecuteRequest{
		URI: "app/two-reads", Operation: "run", Params: entity.Entity{}, CallerCapability: openEntryCap(t, a),
	})
	if err != nil || resp.Status != 200 {
		t.Fatalf("app/two-reads: %v %v (%q)", resp, err, errCode(resp))
	}
	wantNoOpenConnection(t, "the sub-request given WithOpenConnectionOnly (its descendant's remote read)", top.first, nil)
	if top.second == nil || top.second.Status != 200 {
		t.Fatalf("the handler's next sub-request, unmarked: %+v (%q), want 200: the option leaked to a sibling", top.second, errCode(top.second))
	}
	if n := atB.n.Load(); n != 1 {
		t.Fatalf("B counted %d handshakes, want 1 (the unmarked sibling's dial)", n)
	}
}
