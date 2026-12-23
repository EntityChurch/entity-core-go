package peer

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestM2CarrierCannotAnswerForTheAudience is core -M Amendment 1 §9.1 and
// §9.3 at the caller, on a live session: a request whose audience is X, sent
// on the session with a carrier, is answered only under the key whose
// derived peer_id is X — the identity entity that is the signature's signer,
// derives to X, and verifies it, all one candidate. The carrier's own
// signature on its own session ends nothing, carrying its own identity or
// X's beside it; nor does X's signature relabelled to the carrier's signer.
// Mutations: VerifyResponseForAudience falling back to the session key →
// "the carrier signs, carrying itself" ends the wait; VerifyResponse not
// comparing the signer with the candidate → "X signs, signer relabelled"
// ends it.
func TestM2CarrierCannotAnswerForTheAudience(t *testing.T) {
	carrier := startPeer(t, WithSession(true), WithAcceptPlain(true))
	client := startPeer(t, WithSession(true), WithRemotePeer(carrier.PeerID(), PlainAddressScheme+carrier.Addr().String()))
	getReq, getRes, _ := tree.CreateGetRequest("system/type/system/peer", "entity")
	uri := fmt.Sprintf("entity://%s/system/tree", carrier.PeerID())
	if _, err := client.remoteExecute(context.Background(), uri, "get", getReq, getRes); err != nil {
		t.Fatalf("establish: %v", err)
	}
	c := client.Connections()[0]
	cid, err := carrier.Keypair().IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	x, _ := crypto.Generate()
	xid, _ := x.IdentityEntity()
	authorID, _ := client.Keypair().IdentityEntity()

	rid := protocol.NewRequestID()
	root, err := types.ExecuteData{RequestID: rid, URI: fmt.Sprintf("entity://%s/system/tree", x.PeerID()), Operation: "get",
		Params: cbor.RawMessage{0xf6}, Author: authorID.ContentHash, Audience: string(x.PeerID())}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	sent := entity.NewEnvelope(root, nil)
	name := protocol.RequestName(sent)
	answer, _ := types.ExecuteResponseData{RequestID: rid, Status: 200, Result: cbor.RawMessage{0xf6}}.ToEntity()

	// signed returns the answer signed by kp under signer, carrying carry.
	signed := func(kp crypto.Keypair, signer hash.Hash, carry ...entity.Entity) entity.Envelope {
		t.Helper()
		env, err := protocol.SignResponse(kp, signer, entity.NewEnvelope(answer, nil), name, hash.AlgorithmSHA256)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range carry {
			env.Include(e)
		}
		return env
	}
	ch, err := c.registerPending(rid, sent)
	if err != nil {
		t.Fatal(err)
	}
	defer c.pending.Delete(rid)
	for _, forged := range []struct {
		name string
		env  entity.Envelope
	}{
		{"the carrier signs, carrying itself", signed(carrier.Keypair(), cid.ContentHash, cid)},
		{"the carrier signs, carrying X's system/peer and its own", signed(carrier.Keypair(), cid.ContentHash, xid, cid)},
		{"X signs, signer relabelled to the carrier, both carried", signed(x, cid.ContentHash, xid, cid)},
	} {
		c.deliverResponse("test", forged.env)
		select {
		case r := <-ch:
			t.Fatalf("%s: the answer for audience X ended the wait (err %v)", forged.name, r.err)
		case <-time.After(50 * time.Millisecond):
		}
	}
	c.deliverResponse("test", signed(x, xid.ContentHash, xid))
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("control: X's own answer, carrying X's system/peer: %v", r.err)
		}
	case <-time.After(time.Second):
		t.Fatal("control: X's own answer, carrying X's system/peer, did not end the wait")
	}
}
