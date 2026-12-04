package peer

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestForgedResponseIsDiscardedAndCounted is carried-request DRAFT 2 §3a at
// the caller, end to end: over plain a response signed by anyone but the peer
// asked is discarded, the wait stays open, and the peer counts it; the real
// response then ends the wait. Mutation: deliver before verifyResponse → the
// forged response ends the wait and the counter stays 0.
func TestForgedResponseIsDiscardedAndCounted(t *testing.T) {
	server := startPeer(t, WithSession(true), WithAcceptPlain(true))
	client := startPeer(t, WithSession(true), WithRemotePeer(server.PeerID(), PlainAddressScheme+server.Addr().String()))
	getReq, getRes, _ := tree.CreateGetRequest("system/type/system/peer", "entity")
	uri := fmt.Sprintf("entity://%s/system/tree", server.PeerID())
	if _, err := client.remoteExecute(context.Background(), uri, "get", getReq, getRes); err != nil {
		t.Fatalf("establish over plain: %v", err)
	}
	conns := client.Connections()
	if len(conns) == 0 {
		t.Fatal("no connection")
	}
	c := conns[0]

	sent, _ := types.ExecuteData{RequestID: "forge-1", URI: uri, Operation: "get", Params: cbor.RawMessage{0xf6}}.ToEntity()
	sentEnv := entity.NewEnvelope(sent, nil)
	ch := c.registerPending("forge-1", sentEnv)
	defer c.pending.Delete("forge-1")

	stranger, _ := crypto.Generate()
	sid, _ := stranger.IdentityEntity()
	root, _ := types.ExecuteResponseData{RequestID: "forge-1", Status: 200, Result: cbor.RawMessage{0xf6}}.ToEntity()
	forged, err := protocol.SignResponse(stranger, sid.ContentHash, entity.NewEnvelope(root, nil), sent.ContentHash)
	if err != nil {
		t.Fatal(err)
	}
	before := client.DiscardedResponses()
	c.deliverResponse("test", forged)
	select {
	case r := <-ch:
		t.Fatalf("a response signed by a stranger ended the wait: %+v", r)
	case <-time.After(50 * time.Millisecond):
	}
	if got := client.DiscardedResponses() - before; got != 1 {
		t.Fatalf("discarded responses counted %d, want 1", got)
	}

	real, err := server.Dispatcher().SignWireResponse(entity.NewEnvelope(root, nil), sent.ContentHash)
	if err != nil {
		t.Fatal(err)
	}
	c.deliverResponse("test", real)
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("the responder's own signed response: %v", r.err)
		}
	case <-time.After(time.Second):
		t.Fatal("the responder's own signed response did not end the wait")
	}
}

// TestKeptSessionClosingIsDiscardedOnResend is carried-request DRAFT 3 §9's
// F108 row at the caller: a party that kept a signed 503 session_closing for
// a first presentation cannot end the resend's wait with it. A resend without
// once is a new request under a new request_id, so the kept copy matches
// nothing outstanding; a once resend keeps its request_id, but its bytes are
// new, so the kept copy's request names another hash and it is discarded.
// The 503's own text tells the author which. Mutation: skip the request
// comparison in VerifyResponse → the once-resend arm ends the wait.
func TestKeptSessionClosingIsDiscardedOnResend(t *testing.T) {
	server := startPeer(t, WithSession(true), WithAcceptPlain(true))
	client := startPeer(t, WithSession(true), WithRemotePeer(server.PeerID(), PlainAddressScheme+server.Addr().String()))
	getReq, getRes, _ := tree.CreateGetRequest("system/type/system/peer", "entity")
	uri := fmt.Sprintf("entity://%s/system/tree", server.PeerID())
	if _, err := client.remoteExecute(context.Background(), uri, "get", getReq, getRes); err != nil {
		t.Fatalf("establish over plain: %v", err)
	}
	c := client.Connections()[0]

	first, _ := types.ExecuteData{RequestID: "f108-1", URI: uri, Operation: "get", Params: cbor.RawMessage{0xf6}}.ToEntity()
	closing, err := buildSessionClosingResponse("f108-1")
	if err != nil {
		t.Fatal(err)
	}
	kept, err := server.Dispatcher().SignWireResponse(closing, first.ContentHash)
	if err != nil {
		t.Fatal(err)
	}
	_, _, rd, _ := responseStatus(t, kept)
	if !bytes.Contains(rd, []byte("new request_id")) || !bytes.Contains(rd, []byte("once")) {
		t.Fatalf("the 503's text does not tell its author to resend under a new request_id unless once: %q", rd)
	}

	// A resend without once: a new request_id. The kept 503 is an orphan.
	resend, _ := types.ExecuteData{RequestID: "f108-2", URI: uri, Operation: "get", Params: cbor.RawMessage{0xf6}}.ToEntity()
	ch := c.registerPending("f108-2", entity.NewEnvelope(resend, nil))
	c.deliverResponse("test", kept)
	select {
	case r := <-ch:
		t.Fatalf("a kept 503 ended a resend under a new request_id: %+v", r)
	case <-time.After(50 * time.Millisecond):
	}
	c.pending.Delete("f108-2")

	// A once resend: the same request_id, new bytes (re-signed). The kept
	// 503 names the first presentation's hash, so it is discarded.
	yes := true
	exp := uint64(time.Now().UnixMilli() + 30_000)
	onceResend, _ := types.ExecuteData{RequestID: "f108-1", URI: uri, Operation: "get", Params: cbor.RawMessage{0xf6}, Once: &yes, ExpiresAt: &exp}.ToEntity()
	ch = c.registerPending("f108-1", entity.NewEnvelope(onceResend, nil))
	defer c.pending.Delete("f108-1")
	before := client.DiscardedResponses()
	c.deliverResponse("test", kept)
	select {
	case r := <-ch:
		t.Fatalf("a kept 503 ended a once resend's wait: %+v", r)
	case <-time.After(50 * time.Millisecond):
	}
	if got := client.DiscardedResponses() - before; got != 1 {
		t.Fatalf("discarded responses counted %d, want 1", got)
	}
}

// TestIDOnlyRefusalMatchesOnSession is carried-request DRAFT 3 §3a's F114
// match at the caller: a refusal with request_id and no request ends the
// wait only on a session, only signed by the session's peer, and only as a
// refusal. Mutation: make idOnlyRefusalMatches return false → the first arm
// waits out; drop its status test → the 200 arm ends the wait.
func TestIDOnlyRefusalMatchesOnSession(t *testing.T) {
	server := startPeer(t, WithSession(true), WithAcceptPlain(true))
	client := startPeer(t, WithSession(true), WithRemotePeer(server.PeerID(), PlainAddressScheme+server.Addr().String()))
	getReq, getRes, _ := tree.CreateGetRequest("system/type/system/peer", "entity")
	uri := fmt.Sprintf("entity://%s/system/tree", server.PeerID())
	if _, err := client.remoteExecute(context.Background(), uri, "get", getReq, getRes); err != nil {
		t.Fatalf("establish over plain: %v", err)
	}
	c := client.Connections()[0]
	stranger, _ := crypto.Generate()
	sid, _ := stranger.IdentityEntity()

	idOnly := func(rid string, status uint, bySession bool) entity.Envelope {
		root, _ := types.ExecuteResponseData{RequestID: rid, Status: status, Result: cbor.RawMessage{0xf6}}.ToEntity()
		var env entity.Envelope
		var err error
		if bySession {
			env, err = server.Dispatcher().SignWireResponse(entity.NewEnvelope(root, nil), hash.Hash{})
		} else {
			env, err = protocol.SignResponse(stranger, sid.ContentHash, entity.NewEnvelope(root, nil), hash.Hash{})
		}
		if err != nil {
			t.Fatal(err)
		}
		return env
	}
	for _, r := range []struct {
		name      string
		status    uint
		bySession bool
		ends      bool
	}{
		{"a 400 signed by the session's peer ends the wait", 400, true, true},
		{"a 200 naming no request is no refusal: discarded", 200, true, false},
		{"a 400 signed by a stranger: discarded", 400, false, false},
	} {
		t.Run(r.name, func(t *testing.T) {
			rid := protocol.NewRequestID()
			sent, _ := types.ExecuteData{RequestID: rid, URI: uri, Operation: "get", Params: cbor.RawMessage{0xf6}}.ToEntity()
			ch := c.registerPending(rid, entity.NewEnvelope(sent, nil))
			defer c.pending.Delete(rid)
			c.deliverResponse("test", idOnly(rid, r.status, r.bySession))
			select {
			case res := <-ch:
				if !r.ends {
					t.Fatalf("ended the wait: %+v", res)
				}
			case <-time.After(50 * time.Millisecond):
				if r.ends {
					t.Fatal("did not end the wait")
				}
			}
		})
	}
}

// responseStatus decodes a response's status, code and error message.
func responseStatus(t *testing.T, env entity.Envelope) (uint, string, []byte, error) {
	t.Helper()
	rd, err := types.ExecuteResponseDataFromEntity(env.Root)
	if err != nil {
		return 0, "", nil, err
	}
	var errEnt entity.Entity
	var ed types.ErrorData
	if ecf.Decode(rd.Result, &errEnt) != nil || ecf.Decode(errEnt.Data, &ed) != nil {
		return rd.Status, "", nil, nil
	}
	return rd.Status, ed.Code, []byte(ed.Message), nil
}
