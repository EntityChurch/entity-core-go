package main

import (
	"strings"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/peer"
)

// The wiring hint names the path a peer actually binds a remote's TCP profile
// at: system/peer/transport/{peer_id_hex}/{profile-id} (NETWORK §6.5.1a, core
// §3.13 as of 0.8.3.31). It printed system/peer/transport/{Base58 peer_id},
// the shape §3.13 used to name, where no peer looks.
func TestRemoteTransportPathIsWhereAPeerBindsIt(t *testing.T) {
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	pid := kp.PeerID()
	path, err := remoteTransportPath(string(pid))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(path, string(pid)) {
		t.Fatalf("path %q carries the Base58 peer_id; the segment is the identity hash's hex", path)
	}
	p, err := peer.New(peer.WithRemotePeer(pid, "127.0.0.1:1"))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if _, ok := p.LocationIndex().Get(path); !ok {
		var bound []string
		for _, e := range p.LocationIndex().List("system/peer/transport/") {
			bound = append(bound, e.Path)
		}
		t.Fatalf("a peer given WithRemotePeer binds nothing at %q; bound: %v", path, bound)
	}
	if _, err := remoteTransportPath("not-a-peer-id"); err == nil {
		t.Fatal("an undecodable peer_id named a path; want an error")
	}
}
