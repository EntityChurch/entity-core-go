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
	ch, _ := c.registerPending("forge-1", sentEnv)
	defer c.pending.Delete("forge-1")

	stranger, _ := crypto.Generate()
	sid, _ := stranger.IdentityEntity()
	root, _ := types.ExecuteResponseData{RequestID: "forge-1", Status: 200, Result: cbor.RawMessage{0xf6}}.ToEntity()
	forged, err := protocol.SignResponse(stranger, sid.ContentHash, entity.NewEnvelope(root, nil), protocol.RequestName(sentEnv), hash.AlgorithmSHA256)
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

	real, err := server.Dispatcher().SignWireResponse(entity.NewEnvelope(root, nil), protocol.RequestName(sentEnv), hash.AlgorithmSHA256)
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
	kept, err := server.Dispatcher().SignWireResponse(closing, protocol.RequestName(entity.NewEnvelope(first, nil)), hash.AlgorithmSHA256)
	if err != nil {
		t.Fatal(err)
	}
	_, _, rd, _ := responseStatus(t, kept)
	if !bytes.Contains(rd, []byte("new request_id")) || !bytes.Contains(rd, []byte("once")) {
		t.Fatalf("the 503's text does not tell its author to resend under a new request_id unless once: %q", rd)
	}

	// A resend without once: a new request_id. The kept 503 is an orphan.
	resend, _ := types.ExecuteData{RequestID: "f108-2", URI: uri, Operation: "get", Params: cbor.RawMessage{0xf6}}.ToEntity()
	ch, _ := c.registerPending("f108-2", entity.NewEnvelope(resend, nil))
	c.deliverResponse("test", kept)
	select {
	case r := <-ch:
		t.Fatalf("a kept 503 ended a resend under a new request_id: %+v", r)
	case <-time.After(50 * time.Millisecond):
	}
	c.pending.Delete("f108-2")

	// A once resend: the same request_id, new bytes (re-signed). The kept
	// 503 names the first presentation's envelope, so it is discarded.
	yes := true
	exp := uint64(time.Now().UnixMilli() + 30_000)
	onceResend, _ := types.ExecuteData{RequestID: "f108-1", URI: uri, Operation: "get", Params: cbor.RawMessage{0xf6}, Once: &yes, ExpiresAt: &exp}.ToEntity()
	ch, _ = c.registerPending("f108-1", entity.NewEnvelope(onceResend, nil))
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

// TestNoNameEndsNothing is carried-request DRAFT 6 §3a at the caller: a
// response with no request — signed by the session's peer or not, refusal or
// not — ends no wait; nothing matches by request_id alone. DRAFT 3's id-only
// match is withdrawn (F120: it was the same defect, wider). Mutation: accept
// a signed response whose request is zero in VerifyResponse → the first arm
// ends the wait.
func TestNoNameEndsNothing(t *testing.T) {
	server := startPeer(t, WithSession(true), WithAcceptPlain(true))
	client := startPeer(t, WithSession(true), WithRemotePeer(server.PeerID(), PlainAddressScheme+server.Addr().String()))
	getReq, getRes, _ := tree.CreateGetRequest("system/type/system/peer", "entity")
	uri := fmt.Sprintf("entity://%s/system/tree", server.PeerID())
	if _, err := client.remoteExecute(context.Background(), uri, "get", getReq, getRes); err != nil {
		t.Fatalf("establish over plain: %v", err)
	}
	c := client.Connections()[0]
	for _, status := range []uint{400, 401, 200} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			rid := protocol.NewRequestID()
			sent, _ := types.ExecuteData{RequestID: rid, URI: uri, Operation: "get", Params: cbor.RawMessage{0xf6}}.ToEntity()
			ch, _ := c.registerPending(rid, entity.NewEnvelope(sent, nil))
			defer c.pending.Delete(rid)
			root, _ := types.ExecuteResponseData{RequestID: rid, Status: status, Result: cbor.RawMessage{0xf6}}.ToEntity()
			noName, err := server.Dispatcher().SignWireResponse(entity.NewEnvelope(root, nil), hash.Hash{}, hash.AlgorithmSHA256)
			if err != nil {
				t.Fatal(err)
			}
			before := client.DiscardedResponses()
			c.deliverResponse("test", noName)
			select {
			case res := <-ch:
				t.Fatalf("a signed %d naming no request ended the wait: %+v", status, res)
			case <-time.After(50 * time.Millisecond):
			}
			if got := client.DiscardedResponses() - before; got != 1 {
				t.Fatalf("discarded responses counted %d, want 1", got)
			}
		})
	}
}

// TestBrokenCopysRefusalIsDiscarded is carried-request DRAFT 6 §9's F120 row
// at the caller, against a real responder: the caller sends R, whose included
// carries its author's signature; a party on the path writes a copy of R with
// that signature altered (or a chain entry removed) ahead of it. The copy is
// a different envelope, so the responder's signed refusal names the copy, the
// caller discards it, and R's own answer is the one accepted. Plant: register
// the call under R's ROOT hash (DRAFT 3-5's name) → the copy's refusal, named
// the same way, ends the wait.
func TestBrokenCopysRefusalIsDiscarded(t *testing.T) {
	server := startPeer(t, WithSession(true), WithAcceptPlain(true))
	client := startPeer(t, WithSession(true), WithRemotePeer(server.PeerID(), PlainAddressScheme+server.Addr().String()))
	getReq, getRes, _ := tree.CreateGetRequest("system/type/system/peer", "entity")
	uri := fmt.Sprintf("entity://%s/system/tree", server.PeerID())
	if _, err := client.remoteExecute(context.Background(), uri, "get", getReq, getRes); err != nil {
		t.Fatalf("establish over plain: %v", err)
	}
	c := client.Connections()[0]

	author, _ := crypto.Generate()
	aid, _ := author.IdentityEntity()
	rid := protocol.NewRequestID()
	exec, _ := types.ExecuteData{RequestID: rid, URI: uri, Operation: "get", Params: cbor.RawMessage{0xf6}, Author: aid.ContentHash}.ToEntity()
	sig := func(kp crypto.Keypair) entity.Entity {
		e, err := types.SignatureData{Target: exec.ContentHash, Signer: aid.ContentHash,
			Signature: kp.Sign(exec.ContentHash.Bytes())}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	chain, _ := entity.NewEntity("test/chain-signature", cbor.RawMessage{0xa0})
	r := entity.NewEnvelope(exec, nil)
	r.Include(aid)
	r.Include(sig(author))
	r.Include(chain)
	forger, _ := crypto.Generate()
	altered := entity.NewEnvelope(exec, nil)
	altered.Include(aid)
	altered.Include(sig(forger))
	altered.Include(chain)
	stripped := entity.NewEnvelope(exec, nil)
	stripped.Include(aid)
	stripped.Include(sig(author))

	refusal, _ := types.ExecuteResponseData{RequestID: rid, Status: 401, Result: cbor.RawMessage{0xf6}}.ToEntity()
	answer, _ := types.ExecuteResponseData{RequestID: rid, Status: 200, Result: cbor.RawMessage{0xf6}}.ToEntity()
	for _, copy := range []struct {
		name string
		env  entity.Envelope
	}{{"the author's signature altered", altered}, {"a chain signature removed", stripped}} {
		t.Run(copy.name, func(t *testing.T) {
			ch, _ := c.registerPending(rid, r)
			defer c.pending.Delete(rid)
			// The responder names what it received: the copy.
			copysRefusal, err := server.Dispatcher().SignWireResponse(entity.NewEnvelope(refusal, nil), protocol.RequestName(copy.env), hash.AlgorithmSHA256)
			if err != nil {
				t.Fatal(err)
			}
			c.deliverResponse("test", copysRefusal)
			select {
			case res := <-ch:
				t.Fatalf("the copy's refusal ended R's wait: %+v", res)
			case <-time.After(50 * time.Millisecond):
			}
			real, err := server.Dispatcher().SignWireResponse(entity.NewEnvelope(answer, nil), protocol.RequestName(r), hash.AlgorithmSHA256)
			if err != nil {
				t.Fatal(err)
			}
			c.deliverResponse("test", real)
			select {
			case res := <-ch:
				if res.err != nil {
					t.Fatalf("R's own answer: %v", res.err)
				}
			case <-time.After(time.Second):
				t.Fatal("R's own answer did not end the wait")
			}
		})
	}
	// The plant: DRAFT 3-5 named the root, which the copy shares.
	if protocol.RequestName(altered) == protocol.RequestName(r) || protocol.RequestName(stripped) == protocol.RequestName(r) {
		t.Fatal("a copy and R share a name")
	}
	if altered.Root.ContentHash != r.Root.ContentHash {
		t.Fatal("the plant needs the copy to share R's root")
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
