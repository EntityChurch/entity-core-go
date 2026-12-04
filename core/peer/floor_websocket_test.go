package peer

import (
	"context"
	"net"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

func newFloorTestPeer(t *testing.T, listen string, extra ...Option) (*Peer, crypto.Keypair) {
	t.Helper()
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	opts := append([]Option{WithIdentity(kp), WithConnectionGrants(OpenAccessGrants()), WithHandler("system/tree", tree.NewHandler())}, extra...)
	if listen != "" {
		opts = append(opts, WithListenAddr(listen))
	}
	p, err := New(opts...)
	if err != nil {
		t.Fatal(err)
	}
	id, err := kp.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Store().Put(id); err != nil {
		t.Fatal(err)
	}
	return p, kp
}

// PROPOSAL-POST-0.8.3.30-B §3: a listening peer serves ecs over WebSocket
// and publishes that address. go serves it on its stream port at
// FloorWebSocketPath, so one listener answers both a WebSocket dial and a
// TCP dial, and the published profile names it.
//
// Mutation: drop the sniffHTTP branch in ListenReady → the WebSocket dial
// fails; drop publishFloorWebSocket → the profile lookup fails.
func TestAListeningPeerServesTheFloorOverWebSocketOnItsOwnPort(t *testing.T) {
	b, bKP := newFloorTestPeer(t, "127.0.0.1:0", WithSession(true))
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ready := make(chan struct{})
	go func() { _ = b.ListenReady(ctx, ready) }()
	<-ready
	defer b.Close()
	addr := b.Addr().String()

	h, ok := b.LocationIndex().Get(transportProfilePrefix(bKP.PeerID()) + FloorWebSocketProfileID)
	if !ok {
		t.Fatal("the listening peer published no WebSocket profile")
	}
	ent, _ := b.Store().Get(h)
	prof, err := types.WebSocketProfileDataFromEntity(ent)
	if err != nil || prof.Endpoint.URL == "" || prof.Endpoint.URL != b.FloorWebSocketURL() {
		t.Fatalf("published profile %+v (err %v), want the floor URL %q", prof, err, b.FloorWebSocketURL())
	}
	if prof.Endpoint.URL == "ws://"+addr+FloorWebSocketPath {
		t.Fatal("the floor WebSocket listener shares the stream port")
	}

	// K-1: an HTTP request line on the stream port is closed with no byte.
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = raw.Write([]byte("GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n\r\n"))
	_ = raw.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, _ := raw.Read(make([]byte, 1)); n != 0 {
		t.Fatal("the stream port answered an HTTP request line (K-1: closed with no byte)")
	}
	raw.Close()

	probe := func(name string, register func(*Peer) error) {
		t.Helper()
		a, _ := newFloorTestPeer(t, "", WithSession(true))
		defer a.Close()
		if err := register(a); err != nil {
			t.Fatalf("%s: register: %v", name, err)
		}
		req, res, err := tree.CreateGetRequest("system/handler/system/tree", "entity")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.RemoteExecute(ctx, "entity://"+string(bKP.PeerID())+"/system/tree", "get", req, res); err != nil {
			t.Fatalf("%s: a session to the listener failed: %v", name, err)
		}
	}
	probe("websocket", func(a *Peer) error { return a.RegisterRemoteWS(bKP.PeerID(), prof.Endpoint.URL) })
	probe("tcp", func(a *Peer) error { return a.RegisterRemote(bKP.PeerID(), addr) })
}

// B DRAFT 3 §3a item 3: an unspecified address is never published. A peer
// bound to the wildcard serves the WebSocket listener and publishes no
// profile for it. Control: the loopback bind above publishes one.
//
// Mutation: drop the IsUnspecified guard in listenFloorWebSocket → a
// profile naming 0.0.0.0 is published.
func TestAWildcardBoundPeerPublishesNoUnspecifiedWebSocketAddress(t *testing.T) {
	b, bKP := newFloorTestPeer(t, "0.0.0.0:0", WithSession(true))
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ready := make(chan struct{})
	go func() { _ = b.ListenReady(ctx, ready) }()
	<-ready
	defer b.Close()
	if b.FloorWebSocketURL() == "" {
		t.Fatal("the wildcard-bound peer serves no floor WebSocket listener")
	}
	if h, ok := b.LocationIndex().Get(transportProfilePrefix(bKP.PeerID()) + FloorWebSocketProfileID); ok {
		ent, _ := b.Store().Get(h)
		prof, _ := types.WebSocketProfileDataFromEntity(ent)
		t.Fatalf("a wildcard-bound peer published a websocket profile %q", prof.Endpoint.URL)
	}
}
