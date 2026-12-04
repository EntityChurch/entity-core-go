package peer

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/session"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestPlainSessionRemoteExecute: an address that names plain is dialed over
// plain, layer A runs over it unchanged (both proofs name "plain"), and the
// request round-trips — in the clear, which a recorder on the path sees.
func TestPlainSessionRemoteExecute(t *testing.T) {
	server := startPeer(t, WithSession(true), WithAcceptPlain(true))
	raw, _ := ecf.Encode(map[string]string{"content": "over-plain"})
	doc, _ := entity.NewEntity("test/plain-doc", cbor.RawMessage(raw))
	server.Store().Put(doc)
	server.LocationIndex().Set("test/plain-doc", doc.ContentHash)

	rec := startRecorder(t, server.Addr().String())
	client := startPeer(t, WithSession(true), WithRemotePeer(server.PeerID(), PlainAddressScheme+rec.addr))
	getReq, getRes, _ := tree.CreateGetRequest("test/plain-doc", "entity")
	resp, err := client.remoteExecute(context.Background(), fmt.Sprintf("entity://%s/system/tree", server.PeerID()), "get", getReq, getRes)
	if err != nil {
		t.Fatalf("remote execute over plain: %v", err)
	}
	if resp.Status != 200 || resp.Result.ContentHash != doc.ContentHash {
		t.Fatalf("status %d, result %s", resp.Status, resp.Result.Type)
	}
	rec.mu.Lock()
	sent := rec.c2s.Bytes()
	rec.mu.Unlock()
	if !bytes.HasPrefix(sent, []byte("ECP\x01")) || !bytes.Contains(sent, []byte("test/plain-doc")) {
		t.Fatal("the dial did not open plain, or plain's frames were not in the clear")
	}
	// §4.3: the dialer's system/connection record names the binding.
	var records int
	for _, le := range client.LocationIndex().List(types.TypeConnection + "/") {
		ent, ok := client.Store().Get(le.Hash)
		if !ok {
			continue
		}
		d, err := types.ConnectionDataFromEntity(ent)
		if err != nil || d.Parameters["channel"] != session.ChannelPlain {
			t.Fatalf("connection record parameters %v (err %v), want channel plain", d.Parameters, err)
		}
		records++
	}
	if records == 0 {
		t.Fatal("no system/connection record was written")
	}
	for _, c := range client.Connections() {
		if got := c.ConnState().SessionChannel; got != session.ChannelPlain {
			t.Fatalf("the connection records channel %q, want plain", got)
		}
	}
}

// TestPlainRefusedByAPeerThatDidNotEnableIt is §4.4 rule 3 at the peer: the
// default listener closes a plain open, and the dial fails — it is not
// retried over ecs (rule 2).
func TestPlainRefusedByAPeerThatDidNotEnableIt(t *testing.T) {
	server := startPeer(t, WithSession(true))
	rec := startRecorder(t, server.Addr().String())
	client := startPeer(t, WithSession(true))
	_, err := client.Connect(context.Background(), PlainAddressScheme+rec.addr)
	if err == nil {
		t.Fatal("a peer that did not enable plain accepted a plain open")
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if bytes.Contains(rec.c2s.Bytes(), []byte("ECS")) {
		t.Fatal("the refused plain dial was redialed over ecs (§4.4 rule 2)")
	}
}

func TestSplitChannelAddress(t *testing.T) {
	for in, want := range map[string][2]string{
		"127.0.0.1:9": {"ecs", "127.0.0.1:9"},
		"plain://h:1": {"plain", "h:1"},
		"ecs://h:1":   {"ecs", "h:1"},
	} {
		ch, hp, err := SplitChannelAddress(in)
		if err != nil || ch != want[0] || hp != want[1] {
			t.Fatalf("%q → %q %q %v", in, ch, hp, err)
		}
	}
	if _, _, err := SplitChannelAddress("quic://h:1"); err == nil {
		t.Fatal("an unknown channel fell back instead of failing")
	}
}

// TestTLS13SessionRemoteExecute: an address that names tls13 is dialed over
// it, the request round-trips, nothing of it crosses in the clear, and the
// dialer's connection record names tls13 with its negotiated suite.
func TestTLS13SessionRemoteExecute(t *testing.T) {
	server := startPeer(t, WithSession(true), WithAcceptTLS13(true))
	raw, _ := ecf.Encode(map[string]string{"content": "over-tls13"})
	doc, _ := entity.NewEntity("test/tls13-doc", cbor.RawMessage(raw))
	server.Store().Put(doc)
	server.LocationIndex().Set("test/tls13-doc", doc.ContentHash)

	rec := startRecorder(t, server.Addr().String())
	client := startPeer(t, WithSession(true), WithRemotePeer(server.PeerID(), "tls13://"+rec.addr))
	getReq, getRes, _ := tree.CreateGetRequest("test/tls13-doc", "entity")
	resp, err := client.remoteExecute(context.Background(), fmt.Sprintf("entity://%s/system/tree", server.PeerID()), "get", getReq, getRes)
	if err != nil {
		t.Fatalf("remote execute over tls13: %v", err)
	}
	if resp.Status != 200 || resp.Result.ContentHash != doc.ContentHash {
		t.Fatalf("status %d, result %s", resp.Status, resp.Result.Type)
	}
	rec.mu.Lock()
	sent := rec.c2s.Bytes()
	rec.mu.Unlock()
	if len(sent) == 0 || sent[0] != 0x16 || bytes.Contains(sent, []byte("test/tls13-doc")) {
		t.Fatal("the dial did not open TLS, or the request crossed in the clear")
	}
	var records int
	for _, le := range client.LocationIndex().List(types.TypeConnection + "/") {
		ent, ok := client.Store().Get(le.Hash)
		if !ok {
			continue
		}
		d, _ := types.ConnectionDataFromEntity(ent)
		suite, _ := d.Parameters["suite"].(string)
		if d.Parameters["channel"] != session.ChannelTLS13 || !strings.Contains(suite, "X25519MLKEM768") {
			t.Fatalf("connection record parameters %v, want channel tls13 and the negotiated group", d.Parameters)
		}
		records++
	}
	if records == 0 {
		t.Fatal("no system/connection record was written")
	}
}
