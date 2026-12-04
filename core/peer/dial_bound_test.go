package peer

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	coderws "github.com/coder/websocket"

	"go.entitychurch.org/entity-core-go/core/crypto"
)

// A dial into a counterpart that accepts and then goes silent ends
// (rust -30-b, K-73's shape). Before this, Connect ignored ctx and set no
// connect timeout, wsConn's deadlines were no-ops, and PerformConnect read
// neither ctx nor a deadline outside session mode: such a dial never ended,
// and every dispatch queued on its single-flight gate waited with it.
//
// The bound is dialEstablishDeadline, the dialer's mirror of §4.10(f), from
// starting the dial to a verified authenticate response. The tests shorten
// it.

func shortDialBound(t *testing.T) {
	t.Helper()
	old := dialEstablishDeadline
	dialEstablishDeadline = 300 * time.Millisecond
	t.Cleanup(func() { dialEstablishDeadline = old })
}

// silentTCP accepts every connection and never writes. It counts what it
// accepted and holds each socket open until the test ends.
func silentTCP(t *testing.T) (addr string, accepted *int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var n int32
	var mu sync.Mutex
	var held []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			atomic.AddInt32(&n, 1)
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		for _, c := range held {
			c.Close()
		}
		mu.Unlock()
	})
	return ln.Addr().String(), &n
}

// silentWS completes the WebSocket upgrade and never sends a message.
func silentWS(t *testing.T) string {
	t.Helper()
	done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := coderws.Accept(w, r, nil)
		if err != nil {
			return
		}
		<-done
		c.CloseNow()
	}))
	t.Cleanup(func() { close(done); srv.Close() })
	return "ws" + strings.TrimPrefix(srv.URL, "http")
}

// endsWithin runs dial and fails unless it returns an error within limit.
func endsWithin(t *testing.T, limit time.Duration, dial func() error) {
	t.Helper()
	res := make(chan error, 1)
	start := time.Now()
	go func() { res <- dial() }()
	select {
	case err := <-res:
		if err == nil {
			t.Fatalf("the dial into a silent counterpart succeeded")
		}
		t.Logf("ended after %v: %v", time.Since(start).Round(time.Millisecond), err)
	case <-time.After(limit):
		t.Fatalf("the dial into a silent counterpart had not ended after %v", limit)
	}
}

func connectAndPerform(ctx context.Context, p *Peer, addr string, ws bool) error {
	var c *Connection
	var err error
	if ws {
		c, err = p.ConnectWebSocket(ctx, addr)
	} else {
		c, err = p.Connect(ctx, addr)
	}
	if err != nil {
		return err
	}
	defer c.Close()
	kp, _ := crypto.Generate()
	c.ExpectPeer(crypto.PeerID(kp.PeerID()))
	return c.PerformConnect(ctx)
}

func TestDialIntoASilentCounterpartEnds(t *testing.T) {
	shortDialBound(t)
	for _, mode := range []struct {
		name    string
		session bool
	}{{"session", true}, {"no-session", false}} {
		t.Run(mode.name+"/tcp", func(t *testing.T) {
			p := startPeer(t, WithSession(mode.session))
			addr, _ := silentTCP(t)
			endsWithin(t, 3*time.Second, func() error {
				return connectAndPerform(context.Background(), p, addr, false)
			})
		})
		t.Run(mode.name+"/ws", func(t *testing.T) {
			p := startPeer(t, WithSession(mode.session))
			url := silentWS(t)
			endsWithin(t, 3*time.Second, func() error {
				return connectAndPerform(context.Background(), p, url, true)
			})
		})
	}
}

// An upgrade the counterpart never answers is inside the same bound.
func TestWebSocketUpgradeNeverAnsweredEnds(t *testing.T) {
	shortDialBound(t)
	p := startPeer(t, WithSession(true))
	addr, _ := silentTCP(t)
	endsWithin(t, 3*time.Second, func() error {
		return connectAndPerform(context.Background(), p, "ws://"+addr+"/", true)
	})
}

// A cancel ends the dial before the bound does, including a read already
// blocked when it arrives (the deadline moves to the past).
func TestDialEndsOnCancel(t *testing.T) {
	for _, ws := range []bool{false, true} {
		for _, sess := range []bool{true, false} {
			name := map[bool]string{false: "tcp", true: "ws"}[ws] + map[bool]string{true: "/session", false: "/no-session"}[sess]
			t.Run(name, func(t *testing.T) {
				p := startPeer(t, WithSession(sess)) // the 10 s bound stands
				target, _ := silentTCP(t)
				if ws {
					target = silentWS(t)
				}
				ctx, cancel := context.WithCancel(context.Background())
				time.AfterFunc(200*time.Millisecond, cancel)
				endsWithin(t, 3*time.Second, func() error {
					return connectAndPerform(ctx, p, target, ws)
				})
			})
		}
	}
}

// V-1's shape at go: concurrent dispatches to a silent peer all end within
// the bound, and only one connection reaches the counterpart.
func TestConcurrentDispatchesIntoASilentPeerAllEnd(t *testing.T) {
	shortDialBound(t)
	p := startPeer(t, WithSession(true))
	addr, accepted := silentTCP(t)
	kp, _ := crypto.Generate()
	target := crypto.PeerID(kp.PeerID())
	if err := p.RegisterRemote(target, addr); err != nil {
		t.Fatal(err)
	}

	const n = 5
	var wg sync.WaitGroup
	errs := make([]error, n)
	start := time.Now()
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = p.EnsureConnected(context.Background(), target)
		}()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatalf("dispatches into a silent peer had not ended after 3 s")
	}
	t.Logf("all %d ended after %v", n, time.Since(start).Round(time.Millisecond))
	for i, err := range errs {
		if err == nil {
			t.Fatalf("dispatch %d succeeded against a silent peer", i)
		}
	}
	if got := atomic.LoadInt32(accepted); got != 1 {
		t.Fatalf("the silent counterpart accepted %d connections for %d concurrent dispatches, want 1 (single flight)", got, n)
	}
}
