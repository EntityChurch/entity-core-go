package peer

import (
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestConnectParamsFormatIsThePeersOwnSet is -L Amendment 1 §9.2 (SA-PY-157)
// at go: §4.7 step 1a inherits L1's code, and "a format the peer runs" is the
// peer's own set, never what the session negotiated. On a session that
// negotiated SHA-256, a connect:renew whose params is authored under SHA-384 —
// a format go runs and this session did not negotiate — is answered 200; one
// whose params.content_hash is under a reserved code is 400
// unsupported_content_hash_format, carrying request. Mutation: judge params
// against the session's active format → the SHA-384 arm is refused 400.
func TestConnectParamsFormatIsThePeersOwnSet(t *testing.T) {
	server := startPeer(t, WithSession(true), WithAcceptPlain(true))
	client := startPeer(t, WithSession(true), WithRemotePeer(server.PeerID(), PlainAddressScheme+server.Addr().String()))
	_, c := dialPair(t, client, server)
	if f := c.ConnState().ActiveHashFormat; f != hash.AlgorithmSHA256 {
		t.Fatalf("the session negotiated 0x%02x; this test needs SHA-256 active", f)
	}
	renewWith := func(t *testing.T, params any) (entity.Envelope, entity.Envelope) {
		t.Helper()
		base, err := protocol.CreateSessionRenew(hash.AlgorithmSHA256)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := cbor.Unmarshal(base.Root.Data, &m); err != nil {
			t.Fatal(err)
		}
		m["params"] = params
		raw, err := ecf.Encode(m)
		if err != nil {
			t.Fatal(err)
		}
		root, err := entity.NewEntityFormat(hash.AlgorithmSHA256, types.TypeExecute, cbor.RawMessage(raw))
		if err != nil {
			t.Fatal(err)
		}
		env := entity.NewEnvelope(root, nil)
		rid := bestEffortRequestID(root)
		ch, err := c.registerPending(rid, env)
		if err != nil {
			t.Fatal(err)
		}
		defer c.pending.Delete(rid)
		if err := c.SendEnvelope(env); err != nil {
			t.Fatal(err)
		}
		select {
		case r := <-ch:
			if r.err != nil {
				t.Fatal(r.err)
			}
			return env, r.env
		case <-time.After(5 * time.Second):
			t.Fatal("no answer")
		}
		return env, entity.Envelope{}
	}
	sha384, err := entity.NewEntityFormat(hash.AlgorithmSHA384, "primitive/any", cbor.RawMessage{0xa0})
	if err != nil {
		t.Fatal(err)
	}
	_, resp := renewWith(t, sha384)
	if st, code, _, _ := responseStatus(t, resp); st != 200 {
		t.Fatalf("a renew whose params is under SHA-384 (run here, not negotiated) answered %d %q, want 200", st, code)
	}
	reserved := append([]byte{0x02}, make([]byte, 64)...)
	sent, resp := renewWith(t, map[string]any{"type": "primitive/any", "data": cbor.RawMessage{0xa0}, "content_hash": reserved})
	st, code, _, _ := responseStatus(t, resp)
	if st != 400 || code != "unsupported_content_hash_format" {
		t.Fatalf("a renew whose params.content_hash is under a reserved code answered %d %q, want 400 unsupported_content_hash_format", st, code)
	}
	rd, err := types.ExecuteResponseDataFromEntity(resp.Root)
	if err != nil || rd.Request != protocol.RequestName(sent) {
		t.Fatalf("the 400 does not carry the request it answers (member types names its envelope)")
	}
}
