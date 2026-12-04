package peer

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestSessionRemoteExecute: two session-mode peers complete the encrypted
// handshake and the session-proof connect exchange, and a remote tree:get
// round-trips over the session.
func TestSessionRemoteExecute(t *testing.T) {
	server := startPeer(t, WithSession(true))
	raw, _ := ecf.Encode(map[string]string{"content": "over-a-session"})
	doc, _ := entity.NewEntity("test/session-doc", cbor.RawMessage(raw))
	server.Store().Put(doc)
	server.LocationIndex().Set("test/session-doc", doc.ContentHash)

	client := startPeer(t, WithSession(true), WithRemotePeer(server.PeerID(), server.Addr().String()))
	getReq, getRes, _ := tree.CreateGetRequest("test/session-doc", "entity")
	resp, err := client.remoteExecute(context.Background(), fmt.Sprintf("entity://%s/system/tree", server.PeerID()), "get", getReq, getRes)
	if err != nil {
		t.Fatalf("remote execute over a session: %v", err)
	}
	if resp.Status != 200 || resp.Result.ContentHash != doc.ContentHash {
		t.Fatalf("status %d, result %s", resp.Status, resp.Result.Type)
	}
}

// recorder is a TCP relay that keeps every byte each way (K-11's capture).
type recorder struct {
	mu   sync.Mutex
	c2s  bytes.Buffer
	addr string
}

func startRecorder(t *testing.T, target string) *recorder {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &recorder{addr: ln.Addr().String()}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s, err := net.Dial("tcp", target)
			if err != nil {
				c.Close()
				continue
			}
			go func() { _, _ = io.Copy(c, s); c.Close() }()
			go func() {
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						r.mu.Lock()
						r.c2s.Write(buf[:n])
						r.mu.Unlock()
						_, _ = s.Write(buf[:n])
					}
					if err != nil {
						s.Close()
						return
					}
				}
			}()
		}
	}()
	return r
}

// TestSessionNoPlaintextAfterExchange (K-11, initiator → responder): the bytes
// the initiator sends carry no ECF encoding of the connect entities it
// authors — its authenticate params, its public key — and no request path.
func TestSessionNoPlaintextAfterExchange(t *testing.T) {
	server := startPeer(t, WithSession(true))
	rec := startRecorder(t, server.Addr().String())
	client := startPeer(t, WithSession(true), WithRemotePeer(server.PeerID(), rec.addr))
	getReq, getRes, _ := tree.CreateGetRequest("system/handler/system/tree", "entity")
	if _, err := client.remoteExecute(context.Background(), fmt.Sprintf("entity://%s/system/tree", server.PeerID()), "get", getReq, getRes); err != nil {
		t.Fatalf("remote execute through the recorder: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	rec.mu.Lock()
	captured := append([]byte(nil), rec.c2s.Bytes()...)
	rec.mu.Unlock()
	for _, needle := range [][]byte{
		client.keypair.PublicKeyBytes(),
		[]byte(types.TypeAuthenticate),
		[]byte("system/handler/system/tree"),
		[]byte(client.PeerID()),
	} {
		if bytes.Contains(captured, needle) {
			t.Fatalf("plaintext %q crossed the wire after the exchange", needle)
		}
	}
	if !bytes.HasPrefix(captured, []byte("ECS\x01")) {
		t.Fatal("the initiator's first bytes are not the session offer")
	}
}

// TestSessionPeerRefusesPlaintext: a plaintext dialer gets nothing from a
// session peer — its first frame is not a flight 1, so it is closed with no
// byte; a session dialer cannot complete with a plaintext peer.
func TestSessionPeerRefusesPlaintext(t *testing.T) {
	server := startPeer(t, WithSession(true))
	plain := startPeer(t, WithRemotePeer(server.PeerID(), server.Addr().String()))
	getReq, getRes, _ := tree.CreateGetRequest("system/handler/system/tree", "entity")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := plain.remoteExecute(ctx, fmt.Sprintf("entity://%s/system/tree", server.PeerID()), "get", getReq, getRes); err == nil {
		t.Fatal("a plaintext peer reached a session peer")
	}
	plainServer := startPeer(t)
	sess := startPeer(t, WithSession(true), WithRemotePeer(plainServer.PeerID(), plainServer.Addr().String()))
	if _, err := sess.remoteExecute(ctx, fmt.Sprintf("entity://%s/system/tree", plainServer.PeerID()), "get", getReq, getRes); err == nil {
		t.Fatal("a session peer completed with a plaintext peer")
	}
}

// TestSessionIsSymmetric (S-4, K-5/K-18): a serving peer that dials sends its
// grant in authenticate, so the responder can originate an EXECUTE on the
// same session — authority is the capability the callee granted, never which
// end dialed.
func TestSessionIsSymmetric(t *testing.T) {
	server := startPeer(t, WithSession(true))
	client := startPeer(t, WithSession(true), WithRemotePeer(server.PeerID(), server.Addr().String()))
	raw, _ := ecf.Encode(map[string]string{"content": "on-the-dialer"})
	doc, _ := entity.NewEntity("test/dialer-doc", cbor.RawMessage(raw))
	client.Store().Put(doc)
	client.LocationIndex().Set("test/dialer-doc", doc.ContentHash)

	getReq, getRes, _ := tree.CreateGetRequest("system/handler/system/tree", "entity")
	if _, err := client.remoteExecute(context.Background(), fmt.Sprintf("entity://%s/system/tree", server.PeerID()), "get", getReq, getRes); err != nil {
		t.Fatalf("dial: %v", err)
	}
	getReq, getRes, _ = tree.CreateGetRequest("test/dialer-doc", "entity")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := server.remoteExecute(ctx, fmt.Sprintf("entity://%s/system/tree", client.PeerID()), "get", getReq, getRes)
	if err != nil {
		t.Fatalf("the responder could not originate on the session: %v", err)
	}
	if resp.Status != 200 || resp.Result.ContentHash != doc.ContentHash {
		t.Fatalf("the responder's EXECUTE on the session answered %d", resp.Status)
	}
}

// TestSessionDrain (§4.0 Close, K-25): a draining peer answers a new EXECUTE
// 503 session_closing (not admitted), then sends CLOSE; the other end then
// treats what was outstanding as not admitted, and its session ends cleanly.
func TestSessionDrain(t *testing.T) {
	server := startPeer(t, WithSession(true))
	client := startPeer(t, WithSession(true), WithRemotePeer(server.PeerID(), server.Addr().String()))
	uri := fmt.Sprintf("entity://%s/system/tree", server.PeerID())
	getReq, getRes, _ := tree.CreateGetRequest("system/handler/system/tree", "entity")
	if _, err := client.remoteExecute(context.Background(), uri, "get", getReq, getRes); err != nil {
		t.Fatal(err)
	}
	var inbound *Connection
	for _, c := range server.Connections() {
		if !c.IsOutbound() {
			inbound = c
		}
	}
	if inbound == nil {
		t.Fatal("no inbound connection at the server")
	}
	inbound.draining.Store(true) // draining, CLOSE not yet sent
	resp, err := client.remoteExecute(context.Background(), uri, "get", getReq, getRes)
	if err != nil {
		t.Fatalf("a draining peer must still answer: %v", err)
	}
	if resp.Status != 503 {
		t.Fatalf("a new EXECUTE to a draining peer answered %d, want 503 session_closing", resp.Status)
	}
	inbound.draining.Store(false)
	inbound.BeginDrain()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		closed := true
		for _, c := range client.Connections() {
			if c.IsOutbound() && !c.IsClosed() {
				closed = false
			}
		}
		if closed {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the dialer's session did not end after the drained peer's CLOSE")
}

// TestPeerDrainEndsEverySession is the shutdown G-E-2 asks for (§4.0, arch
// ROUTING-2026-10-15-c): Peer.Drain drains every session, so the dialer sees
// CLOSE and its session ends cleanly, and Drain returns once they have ended
// rather than at the deadline. Mutation: make Drain return without calling
// BeginDrain → the dialer's session never ends and Drain waits out its ctx.
func TestPeerDrainEndsEverySession(t *testing.T) {
	server := startPeer(t, WithSession(true))
	client := startPeer(t, WithSession(true), WithRemotePeer(server.PeerID(), server.Addr().String()))
	uri := fmt.Sprintf("entity://%s/system/tree", server.PeerID())
	getReq, getRes, _ := tree.CreateGetRequest("system/handler/system/tree", "entity")
	if _, err := client.remoteExecute(context.Background(), uri, "get", getReq, getRes); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	server.Drain(ctx)
	if ctx.Err() != nil {
		t.Fatalf("Drain ran to its ctx (%v) — a session did not end", time.Since(start))
	}
	for _, c := range client.Connections() {
		if c.IsOutbound() && !c.IsClosed() {
			t.Fatal("the dialer's session is still open after the server drained")
		}
	}
}

// TestResendOnANewConnectionIsANewRequestID is F108 at the caller
// (carried-request DRAFT 4 §4.2a): the same request sent on a fresh
// connection after the first one ended carries a different request_id, so
// it is a different EXECUTE and no kept answer to the first verifies
// against it. A per-connection counter restarts at the same value; this was
// live in go until 2026-10-15. Mutation: restore a per-Session counter for
// requestID in Connection.Execute → both requests carry the same id.
func TestResendOnANewConnectionIsANewRequestID(t *testing.T) {
	var mu sync.Mutex
	var ids []string
	server := startPeer(t, WithSession(true), WithDispatchHook("ids", func(ev handler.DispatchEvent) {
		if ev.Phase == handler.DispatchEntry && ev.Operation == "get" {
			mu.Lock()
			ids = append(ids, ev.RequestID)
			mu.Unlock()
		}
	}))
	client := startPeer(t, WithSession(true), WithRemotePeer(server.PeerID(), server.Addr().String()))
	uri := fmt.Sprintf("entity://%s/system/tree", server.PeerID())
	getReq, getRes, _ := tree.CreateGetRequest("system/handler/system/tree", "entity")
	for i := 0; i < 2; i++ {
		if _, err := client.remoteExecute(context.Background(), uri, "get", getReq, getRes); err != nil {
			t.Fatalf("send %d: %v", i, err)
		}
		client.closeRemoteConnections()
	}
	mu.Lock()
	defer mu.Unlock()
	if len(ids) != 2 {
		t.Fatalf("saw %d get dispatches, want 2: %q", len(ids), ids)
	}
	if ids[0] == ids[1] {
		t.Fatalf("the resend on a new connection reused request_id %q: it is the same EXECUTE (F108)", ids[0])
	}
}
