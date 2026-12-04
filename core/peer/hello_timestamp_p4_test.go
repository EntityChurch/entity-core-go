package peer

import (
	"bytes"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// P-4 (PROPOSAL-POST-0.8.3.23 §1 P-4 / go R2): the initiator MUST reject a
// response hello that omits §3.8's non-optional `timestamp`. go's initiator did
// not check before this; rust↔rust passed in both directions while both ends
// omitted the member, invisible until a stricter impl dialled in.
//
// Drives the real initiator path extractHelloResponse with a hand-built hello
// response whose hello result carries, or omits, the timestamp key. (A missing
// uint64 decodes to a silent 0, so the check is on KEY PRESENCE.)
func TestP4_InitiatorRejectsResponseHelloWithoutTimestamp(t *testing.T) {
	// buildHelloResponse wraps a hello data map into an EXECUTE_RESPONSE envelope,
	// exactly as the responder would, so extractHelloResponse sees a real frame.
	buildHelloResponse := func(t *testing.T, helloData map[string]any) entity.Envelope {
		t.Helper()
		helloRaw, err := cbor.Marshal(helloData)
		if err != nil {
			t.Fatalf("marshal hello data: %v", err)
		}
		helloEnt, err := entity.NewEntity(types.TypeHello, cbor.RawMessage(helloRaw))
		if err != nil {
			t.Fatalf("hello entity: %v", err)
		}
		resultRaw, err := ecf.Encode(helloEnt)
		if err != nil {
			t.Fatalf("encode hello result: %v", err)
		}
		respEnt, err := types.ExecuteResponseData{
			RequestID: "c-1",
			Status:    200,
			Result:    cbor.RawMessage(resultRaw),
		}.ToEntity()
		if err != nil {
			t.Fatalf("response entity: %v", err)
		}
		return entity.NewEnvelope(respEnt, nil)
	}

	base := func() map[string]any {
		return map[string]any{
			"peer_id":   "2KGh7hCV4mwsBWK5cnZ9Gtcm3EnXrWPs4Pa9Up8kRDZmb7",
			"nonce":     []byte{1, 2, 3, 4},
			"protocols": []any{"entity-core/7"},
		}
	}

	t.Run("omitted timestamp fails the handshake", func(t *testing.T) {
		env := buildHelloResponse(t, base()) // no timestamp key
		if _, _, _, err := extractHelloResponse(env); err == nil {
			t.Fatal("P-4: a response hello without timestamp must fail the handshake")
		}
	})

	t.Run("control: timestamp present succeeds", func(t *testing.T) {
		d := base()
		d["timestamp"] = uint64(1700000000000)
		env := buildHelloResponse(t, d)
		if _, _, _, err := extractHelloResponse(env); err != nil {
			t.Fatalf("control: a well-formed response hello must succeed: %v", err)
		}
	})

	// §3.8 binds every non-optional member, not only timestamp. Each row was
	// accepted until 2026-10-05; an omitted peer_id completed the handshake with
	// an empty remote identity.
	for _, tc := range []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"omitted peer_id", func(d map[string]any) { delete(d, "peer_id") }},
		{"omitted nonce", func(d map[string]any) { delete(d, "nonce") }},
		{"omitted protocols", func(d map[string]any) { delete(d, "protocols") }},
		{"null protocols", func(d map[string]any) { d["protocols"] = nil }},
		{"null peer_id", func(d map[string]any) { d["peer_id"] = nil }},
		{"peer_id that is not a peer-id", func(d map[string]any) { d["peer_id"] = "not-a-peer-id" }},
		{"timestamp of the wrong type", func(d map[string]any) { d["timestamp"] = "yesterday" }},
		// X-4 (PROPOSAL-POST-0.8.3.24): the response peer_id is a `peer_id`
		// field, so it must be CANONICAL, not merely decodable. Both of these
		// decode, and both completed the handshake before X-4.
		{"peer_id in the SHA-256 form of an Ed25519 key (X-4)", func(d map[string]any) {
			d["peer_id"] = crypto.Base58EncodeForTests(append([]byte{0x01, 0x01}, bytes.Repeat([]byte{0x33}, 32)...))
		}},
		{"Ed25519 peer_id with a 33-byte digest (X-4)", func(d map[string]any) {
			d["peer_id"] = crypto.Base58EncodeForTests(append([]byte{0x01, 0x00}, bytes.Repeat([]byte{0x33}, 33)...))
		}},
	} {
		t.Run(tc.name+" fails the handshake", func(t *testing.T) {
			d := base()
			d["timestamp"] = uint64(1700000000000)
			tc.mutate(d)
			if _, _, _, err := extractHelloResponse(buildHelloResponse(t, d)); err == nil {
				t.Fatalf("P-4: a response hello with %s must fail the handshake (§3.8)", tc.name)
			}
		})
	}

	t.Run("control: timestamp:0 present is accepted (presence, not value)", func(t *testing.T) {
		d := base()
		d["timestamp"] = uint64(0)
		env := buildHelloResponse(t, d)
		if _, _, _, err := extractHelloResponse(env); err != nil {
			t.Fatalf("a present timestamp member (even 0) satisfies §3.8 presence: %v", err)
		}
	})
}
