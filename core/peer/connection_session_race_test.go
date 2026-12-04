package peer

import (
	"context"
	"sync"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
)

// Session() is called by embedders from any goroutine, and the natural shape
// is a poll over Connections() while connections come up (workbench-go
// ROUTING-2026-11-19-c). The accepted side's session is assigned on the serve
// goroutine when the handshake completes; the poller must not race it. Run
// under -race: before sessionMu, the read in Session() and the assignment in
// initServerSessionLocked were both unsynchronized.
func TestConnectionSession_PollingWhileTheHandshakeCompletesIsRaceFree(t *testing.T) {
	serverKP, _ := crypto.Generate()
	server, err := New(WithIdentity(serverKP), WithListenAddr("127.0.0.1:0"))
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ready := make(chan struct{})
	go func() { server.ListenReady(ctx, ready) }()
	<-ready

	clientKP, _ := crypto.Generate()
	client, err := New(WithIdentity(clientKP))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	stop := make(chan struct{})
	seen := make(chan crypto.PeerID, 1)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			for _, c := range server.Connections() {
				if s := c.Session(); s != nil {
					select {
					case seen <- s.RemotePeerID:
					default:
					}
				}
			}
		}
	}()

	const dials = 8
	for i := 0; i < dials; i++ {
		conn, err := client.Connect(ctx, server.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		if err := conn.PerformConnect(ctx); err != nil {
			t.Fatalf("connect %d: %v", i, err)
		}
		if s := conn.Session(); s == nil || s.RemotePeerID != serverKP.PeerID() {
			t.Fatalf("dial %d: dialer session %+v, want remote %s", i, s, serverKP.PeerID())
		}
	}

	select {
	case got := <-seen:
		if got != clientKP.PeerID() {
			t.Errorf("accepted session names %s, want the dialer %s", got, clientKP.PeerID())
		}
	case <-time.After(5 * time.Second):
		t.Error("the poller never saw an established accepted session")
	}
	close(stop)
	wg.Wait()
}
