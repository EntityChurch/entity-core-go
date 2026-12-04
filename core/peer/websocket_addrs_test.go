package peer

import (
	"context"
	"net"
	"testing"
	"time"
)

// TestWebSocketAddrs_ReportsAPort0Bind is workbench W-27f-1: a ws listener's
// bound address is readable, including the port a :0 bind chose, while it is
// bound and not after. Addr stays the TCP listener's. Mutation: drop the
// append in ListenWebSocketReady → "while bound" reports none.
func TestWebSocketAddrs_ReportsAPort0Bind(t *testing.T) {
	p, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if got := p.WebSocketAddrs(); got != nil {
		t.Fatalf("before any listener: %v", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- p.ListenWebSocketReady(ctx, "127.0.0.1:0", "/ws", ready) }()
	<-ready
	got := p.WebSocketAddrs()
	if len(got) != 1 {
		t.Fatalf("while bound: %v, want one address", got)
	}
	tcp, ok := got[0].(*net.TCPAddr)
	if !ok || tcp.Port == 0 {
		t.Fatalf("while bound: %v, want the port the :0 bind chose", got[0])
	}
	if c, err := net.DialTimeout("tcp", tcp.String(), time.Second); err != nil {
		t.Fatalf("the reported address does not accept: %v", err)
	} else {
		c.Close()
	}
	if p.Addr() != nil {
		t.Fatalf("Addr reports %v for a peer with no TCP listener", p.Addr())
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := p.WebSocketAddrs(); got != nil {
		t.Fatalf("after the listener returned: %v", got)
	}
}
