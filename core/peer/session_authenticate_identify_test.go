package peer

import (
	"context"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestSessionAuthenticateIsIdentifiedByURIAndOperation is the amendment's D-1
// leaning (a) before establishment: a frame is an authenticate when its uri
// and operation say so, and only a uri or operation that is not text makes it
// "anything else" (no frame, the session ends). An authenticate with another
// member mistyped is still one, refused 400 by member types. Mutation: decode
// the whole EXECUTE again → the mistyped-audience row reads false.
func TestSessionAuthenticateIsIdentifiedByURIAndOperation(t *testing.T) {
	envOf := func(m map[string]any) entity.Envelope {
		raw, err := ecf.Encode(m)
		if err != nil {
			t.Fatal(err)
		}
		root, err := entity.NewEntity(types.TypeExecute, cbor.RawMessage(raw))
		if err != nil {
			t.Fatal(err)
		}
		return entity.NewEnvelope(root, nil)
	}
	base := func() map[string]any {
		return map[string]any{"request_id": "a", "uri": "system/protocol/connect", "operation": "authenticate", "params": map[string]any{}}
	}
	audience := base()
	audience["audience"] = uint64(7)
	uri := base()
	uri["uri"] = uint64(7)
	op := base()
	op["operation"] = uint64(7)
	for _, r := range []struct {
		name string
		m    map[string]any
		want bool
	}{{"well-formed", base(), true}, {"audience mistyped", audience, true}, {"uri not text", uri, false}, {"operation not text", op, false}} {
		if got := isSessionAuthenticate(envOf(r.m)); got != r.want {
			t.Errorf("%s: isSessionAuthenticate = %v, want %v", r.name, got, r.want)
		}
	}
}

// TestDrainAnswersAnExecuteWhoseMembersDoNotDecode is §5.2's order at a
// draining peer: 503 session_closing comes before member types, so an
// EXECUTE whose operation is not text is answered 503 with its request_id,
// not dropped. Mutation: answer only an EXECUTE that decodes, as before
// 2026-10-17 → no response, and this fails.
func TestDrainAnswersAnExecuteWhoseMembersDoNotDecode(t *testing.T) {
	raw, err := ecf.Encode(map[string]any{"request_id": "drain-1", "uri": "system/tree", "operation": uint64(7), "params": map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	root, err := entity.NewEntity(types.TypeExecute, cbor.RawMessage(raw))
	if err != nil {
		t.Fatal(err)
	}
	c := &Connection{}
	resp, err := c.drainRefusal(entity.NewEnvelope(root, nil))
	if err != nil {
		t.Fatal(err)
	}
	rd, err := types.ExecuteResponseDataFromEntity(resp.Root)
	if err != nil {
		t.Fatal(err)
	}
	if rd.Status != 503 || rd.RequestID != "drain-1" {
		t.Fatalf("got %d for request_id %q, want 503 for drain-1", rd.Status, rd.RequestID)
	}
}

// TestExecuteSendsAConnectOperationBare is the sender half of the amendment's
// D-6 and D-13: a peer refuses a connect operation that carries any of
// author, capability, audience or expires_at, so go's general Execute sends
// one bare, as its keepalive ping always did — the responder here is go's,
// so any of the four written would read 400. Mutation: make isConnectURI
// return false → the ping is authored and answered 400.
func TestExecuteSendsAConnectOperationBare(t *testing.T) {
	server := startPeer(t, WithSession(true))
	client := startPeer(t, WithSession(true), WithRemotePeer(server.PeerID(), server.Addr().String()))
	ping, err := types.PingData{Timestamp: 1, Sequence: 1}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.RemoteExecute(context.Background(), "entity://"+string(server.PeerID())+"/system/protocol/connect", "ping", ping, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != 200 || resp.Result.Type != types.TypeNetworkPong {
		t.Fatalf("a connect ping through Execute answered %d %q, want 200 %s", resp.Status, resp.Result.Type, types.TypeNetworkPong)
	}
}
