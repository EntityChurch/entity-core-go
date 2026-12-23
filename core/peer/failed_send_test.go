package peer

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// A send that fails over a session believed open (ENTITY-CORE-PROTOCOL
// §6.11(c), §6.12), in process at the outbound layer. A dial is counted as an
// authenticate EXECUTE begun at B.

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

// severingProxy stands between A and B's listener. Armed, it cuts both sides
// of every connection it carries the moment A's next bytes arrive, and
// forwards none of them: the request A sent is lost on a session A believed
// active, with no CLOSE reaching A (core §4.0 (4): a truncated transport).
// B's listener stays reachable through it, so a dial from A would be counted.
type severingProxy struct {
	ln     net.Listener
	target string
	armed  atomic.Bool
	cuts   atomic.Int64
	mu     sync.Mutex
	conns  []net.Conn
}

func startSeveringProxy(t *testing.T, target string) *severingProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	px := &severingProxy{ln: ln, target: target}
	go px.serve()
	t.Cleanup(func() {
		ln.Close()
		px.mu.Lock()
		for _, c := range px.conns {
			c.Close()
		}
		px.mu.Unlock()
	})
	return px
}

func (px *severingProxy) addr() string { return px.ln.Addr().String() }

func (px *severingProxy) serve() {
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

func (px *severingProxy) pipe(src, dst net.Conn, fromA bool) {
	buf := make([]byte, 64<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if fromA && px.armed.Load() {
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

// failedSendQuiet is how long B is watched for a dial after a failed send:
// longer than a redial to a loopback listener takes.
const failedSendQuiet = 1500 * time.Millisecond

// TestFailedSend_AnswersTheTransportsCode: A dialed B and holds the session;
// its stream is severed under A's next request, with no CLOSE reaching A, and
// B stays reachable. The dispatch answers the transport's code,
// connection_broken or recv_timeout (§6.12); nothing resends it, so B counts no
// dial (§6.11(c)); and the seam writes suspect / transport-error (NETWORK
// §5.4a).
//
// Before this, go's unmarked failed send answered no transport code at all:
// an untyped error, which dispatch-outbound answered 502
// reentry_dispatch_failed.
func TestFailedSend_AnswersTheTransportsCode(t *testing.T) {
	var atB authCounter
	b := startPeer(t, WithSession(true), WithWireHook("count", atB.hook))
	px := startSeveringProxy(t, b.Addr().String())
	a := startPeer(t, WithSession(true), WithRemotePeer(b.PeerID(), px.addr()))
	uri, req, res := treeGet(t, b.PeerID())

	// A opens the session: the count sees the dial.
	if resp, err := a.remoteExecute(context.Background(), uri, "get", req, res); err != nil || resp.Status != 200 {
		t.Fatalf("A dials B: %v %v", resp, err)
	}
	if n := atB.n.Load(); n != 1 {
		t.Fatalf("B counted %d handshakes for A's dial, want 1: without it a zero below is not evidence", n)
	}

	px.armed.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := a.remoteExecute(ctx, uri, "get", req, res)
	if px.cuts.Load() == 0 {
		t.Fatal("harness: the proxy cut nothing, so no send failed")
	}
	if resp != nil {
		t.Fatalf("a send severed under the request was answered %d, want the transport's code (connection_broken or recv_timeout)", resp.Status)
	}
	code, ok := handler.TransportErrorCode(err)
	if !ok || (code != handler.CodeConnectionBroken && code != handler.CodeRecvTimeout) {
		t.Fatalf("a send severed under the request failed with %v, want it to carry connection_broken or recv_timeout (§6.12)", err)
	}

	time.Sleep(failedSendQuiet)
	if n := atB.n.Load(); n != 1 {
		t.Fatalf("B counted %d handshakes after the failed send, want still 1: nothing resends it (§6.11(c))", n)
	}
	h, ok := statusHash(a, b.PeerID())
	if !ok {
		t.Fatal("no peer status for B: the failed send must demote (NETWORK §5.4a)")
	}
	ent, _ := a.Store().Get(h)
	sd, derr := types.PeerStatusDataFromEntity(ent)
	if derr != nil || sd.Status != types.PeerStatusSuspect || sd.Reason != types.PeerStatusReasonTransportError {
		t.Fatalf("B's status after the failed send: %+v %v, want suspect / transport-error", sd, derr)
	}
}

// TestFailedSend_IsNotResentOverTheTargetsSession: B also holds a session it
// opened to A. A's send to B over A's own session is severed before any byte
// reaches B; the dispatch answers the transport's code, and B never runs the
// request, because nothing resends it over B's session either (§6.11(c); the
// shape py had, py -08-c §2 item 1). The proxy forwards nothing after the cut,
// so any get B dispatches after it is a resend.
func TestFailedSend_IsNotResentOverTheTargetsSession(t *testing.T) {
	var gets atomic.Int32
	b := startPeer(t, WithSession(true), WithDispatchHook("count", func(ev handler.DispatchEvent) {
		if ev.Phase == handler.DispatchEntry && ev.Operation == "get" && strings.HasSuffix(ev.TargetURI, "/system/tree") {
			gets.Add(1)
		}
	}))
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
	if n := gets.Load(); n != 1 {
		t.Fatalf("B dispatched %d gets before the cut, want 1", n)
	}

	px.armed.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := a.remoteExecute(ctx, uri, "get", req, res)
	if px.cuts.Load() == 0 {
		t.Fatal("harness: the proxy cut nothing, so no send failed")
	}
	if resp != nil {
		t.Fatalf("a severed send was answered %d: it was resent and run", resp.Status)
	}
	if code, ok := handler.TransportErrorCode(err); !ok || (code != handler.CodeConnectionBroken && code != handler.CodeRecvTimeout) {
		t.Fatalf("a severed send failed with %v, want connection_broken or recv_timeout", err)
	}
	time.Sleep(failedSendQuiet)
	if n := gets.Load(); n != 1 {
		t.Fatalf("B dispatched %d gets, want still 1: the failed send was resent (§6.11(c))", n)
	}
}
