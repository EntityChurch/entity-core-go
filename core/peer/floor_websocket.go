package peer

import (
	"context"
	"net"
	"net/http"
	"time"
)

// FloorWebSocketPath is the URL path of the WebSocket listener every
// listening session peer serves ecs on (PROPOSAL-POST-0.8.3.30-B §3, the
// transport floor).
const FloorWebSocketPath = "/ws"

// FloorWebSocketProfileID is the profile-id of the WebSocket profile a
// listening peer publishes for itself, under its own
// system/peer/transport/{identity-hash}/ prefix.
const FloorWebSocketProfileID = defaultWSProfileID

// FloorWebSocketURL is the ws:// URL this peer serves the floor at, or ""
// before ListenReady has bound it (or for a peer that does not listen).
func (p *Peer) FloorWebSocketURL() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.floorWS
}

// listenFloorWebSocket binds the floor WebSocket listener on an ephemeral
// port of the stream listener's host, serves it until ctx ends, and
// publishes its URL as this peer's own websocket profile. An ephemeral port
// adds no option and cannot collide; a dialer learns the address from the
// published profile. For a wildcard bind (0.0.0.0, ::) nothing is
// published: an unspecified address is never published (B DRAFT 3 §3a item
// 3), and with no advertise address this peer does not know a host a dialer
// can reach. The listener is still served.
func (p *Peer) listenFloorWebSocket(ctx context.Context, stream net.Addr) error {
	host, _, err := net.SplitHostPort(stream.String())
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		return err
	}
	url := "ws://" + ln.Addr().String() + FloorWebSocketPath
	mux := http.NewServeMux()
	mux.HandleFunc(FloorWebSocketPath, p.webSocketHandler(func() string { return url }, FloorWebSocketPath))
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	go func() {
		<-ctx.Done()
		_ = srv.Shutdown(context.Background())
		_ = ln.Close()
	}()
	p.mu.Lock()
	p.floorWS = url
	p.mu.Unlock()
	if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		p.debugf("floor websocket listener at %s: wildcard bind, no profile published (B §3a: an unspecified address is never published)", url)
		return nil
	}
	if err := p.RegisterRemoteWS(p.PeerID(), url); err != nil {
		p.debugf("publish floor websocket profile: %v", err)
	}
	return nil
}
