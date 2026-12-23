package peer

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestM2RefusalsBeforeDispatchCarryTheResponderIdentity is core -M M2 as
// Amendment 1 §9.2 rules it, at the responder's reply paths that answer an
// envelope without reaching a handler: a member-types refusal (DispatchEnvelope's
// undecoded-root branch) and a draining peer's 503 session_closing. Each,
// answering a request whose author is not the session's peer, carries the
// responder's system/peer; each, answering the session's peer, need not
// (control). Mutations: sign the member-types refusal with SignWireResponse
// alone, or build sessionClosing without SignWireResponseFor → the first arm
// of that path goes red.
func TestM2RefusalsBeforeDispatchCarryTheResponderIdentity(t *testing.T) {
	server := startPeer(t, WithSession(true), WithAcceptPlain(true))
	client := startPeer(t, WithSession(true), WithRemotePeer(server.PeerID(), PlainAddressScheme+server.Addr().String()))
	getReq, getRes, _ := tree.CreateGetRequest("system/type/system/peer", "entity")
	uri := fmt.Sprintf("entity://%s/system/tree", server.PeerID())
	if _, err := client.remoteExecute(context.Background(), uri, "get", getReq, getRes); err != nil {
		t.Fatalf("establish: %v", err)
	}
	var sc *Connection
	deadline := time.Now().Add(2 * time.Second)
	for sc == nil && time.Now().Before(deadline) {
		for _, c := range server.Connections() {
			if !c.IsOutbound() && c.ConnState() != nil && c.ConnState().RemotePeerID == client.PeerID() {
				sc = c
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if sc == nil {
		t.Fatal("the server holds no session from the client")
	}
	serverID, err := server.Keypair().IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	clientID, err := client.Keypair().IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	other, _ := crypto.Generate()
	otherID, _ := other.IdentityEntity()

	// request authors a get whose params is a text string — no entity, so
	// member types refuses it — signed by kp as author.
	request := func(kp crypto.Keypair, author entity.Entity) entity.Envelope {
		t.Helper()
		root, err := types.ExecuteData{RequestID: protocol.NewRequestID(), URI: uri, Operation: "get",
			Params: cbor.RawMessage{0x61, 'x'}, Author: author.ContentHash, Audience: string(server.PeerID())}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		sig, err := types.SignatureData{Target: root.ContentHash, Signer: author.ContentHash, Signature: kp.Sign(root.ContentHash.Bytes())}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		env := entity.NewEnvelope(root, nil)
		env.Include(author)
		env.Include(sig)
		return env
	}
	carries := func(resp entity.Envelope) bool {
		_, ok := resp.FindIncluded(serverID.ContentHash)
		return ok
	}

	for _, path := range []struct {
		name   string
		answer func(entity.Envelope) (entity.Envelope, error)
		status uint
	}{
		{"member types", func(env entity.Envelope) (entity.Envelope, error) {
			return server.Dispatcher().DispatchEnvelope(context.Background(), env, sc.ConnState())
		}, 400},
		{"session_closing", sc.drainRefusal, 503},
	} {
		t.Run(path.name, func(t *testing.T) {
			env := request(other, otherID)
			resp, err := path.answer(env)
			if err != nil {
				t.Fatal(err)
			}
			if st, _, _, _ := responseStatus(t, resp); st != path.status {
				t.Fatalf("answered %d, want %d", st, path.status)
			}
			if !carries(resp) {
				t.Fatalf("a %d to a request authored by another identity carries no responder system/peer (-M Am. 1 §9.2)", path.status)
			}
			if err := protocol.VerifyResponse(resp, serverID, protocol.RequestName(env)); err != nil {
				t.Fatalf("the refusal does not verify under the carried identity, naming the envelope: %v", err)
			}
			ctl := request(client.Keypair(), clientID)
			resp, err = path.answer(ctl)
			if err != nil {
				t.Fatal(err)
			}
			// go's condition, not the spec's: M2 does not forbid the entry here,
			// and go leaves it out (responderIdentityOwed).
			if carries(resp) {
				t.Fatalf("control: a %d to the session's own peer carries the responder's system/peer; M2 does not bind it", path.status)
			}
		})
	}
}
