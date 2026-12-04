package protocol

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// 0.8.3.22 — hello.timestamp is a required unsigned-integer member (§4.7 step 4),
// and its value is informational (never a refusal reason); a half-open ping is
// 409 from a responder that implements ping (go does), 501 from one that does not.

// TestHelloTimestampIsUint pins the presence+type helper directly: a bare uint64
// struct field cannot tell "absent" from "present zero", so the guard reads the
// params map. Mutation: drop the `ok` presence check in helloTimestampIsUint and
// the absent case flips to true.
func TestHelloTimestampIsUint(t *testing.T) {
	enc := func(m map[string]any) []byte {
		b, err := ecf.Encode(m)
		if err != nil {
			t.Fatalf("encode: %v", err)
		}
		return b
	}
	if !helloTimestampIsUint(enc(map[string]any{"timestamp": uint64(123), "peer_id": "x"})) {
		t.Fatal("present uint timestamp must be valid")
	}
	if !helloTimestampIsUint(enc(map[string]any{"timestamp": uint64(0), "peer_id": "x"})) {
		t.Fatal("present zero timestamp must be valid (present, a uint)")
	}
	if helloTimestampIsUint(enc(map[string]any{"peer_id": "x"})) {
		t.Fatal("absent timestamp must be invalid (§4.7 step 4, 0.8.3.22)")
	}
	if helloTimestampIsUint(enc(map[string]any{"timestamp": "123", "peer_id": "x"})) {
		t.Fatal("string timestamp must be invalid (not an unsigned integer)")
	}
	if helloTimestampIsUint(enc(map[string]any{"timestamp": int64(-5), "peer_id": "x"})) {
		t.Fatal("negative-int timestamp must be invalid (not an unsigned integer)")
	}
	if helloTimestampIsUint([]byte{0x00, 0x01, 0x02}) {
		t.Fatal("undecodable params must be invalid")
	}
}

// buildHelloWithData wraps a HelloData-shaped data map into a hello EXECUTE
// envelope (authored at the floor format via entity.NewEntity → canonical ECF +
// content_hash), so a test can omit or mistype a member the struct cannot.
func buildHelloWithData(t *testing.T, data map[string]any) entity.Envelope {
	t.Helper()
	raw, err := ecf.Encode(data)
	if err != nil {
		t.Fatalf("encode hello data: %v", err)
	}
	helloEnt, err := entity.NewEntity(types.TypeHello, cbor.RawMessage(raw))
	if err != nil {
		t.Fatalf("new hello entity: %v", err)
	}
	paramsRaw, err := ecf.Encode(helloEnt)
	if err != nil {
		t.Fatalf("encode hello entity: %v", err)
	}
	execEnt, err := types.ExecuteData{
		RequestID: "connect-hello-ts",
		URI:       connectPath,
		Operation: "hello",
		Params:    cbor.RawMessage(paramsRaw),
	}.ToEntity()
	if err != nil {
		t.Fatalf("to entity: %v", err)
	}
	return entity.NewEnvelope(execEnt, nil)
}

// TestHelloAbsentTimestampIsInvalidRequest drives an absent-timestamp hello to the
// wire and pins 400 invalid_request. A well-formed hello (all required members,
// timestamp present) still reaches 200 — the positive control that the step-4
// check does not over-reject.
func TestHelloAbsentTimestampIsInvalidRequest(t *testing.T) {
	localKP, _ := crypto.Generate()
	dialerKP, _ := crypto.Generate()
	d := newF12Dispatcher(t, localKP)

	base := func() map[string]any {
		return map[string]any{
			"peer_id":      string(dialerKP.PeerID()),
			"nonce":        make([]byte, 32),
			"protocols":    []string{"entity-core/1.0"},
			"hash_formats": DefaultAdvertisedHashFormats(),
			"key_types":    DefaultAdvertisedKeyTypes(),
		}
	}

	// Absent timestamp → 400 invalid_request (§4.7 step 4).
	m := base()
	if st, code := dispatchStatusCode(t, d, buildHelloWithData(t, m), NewConnectionState()); st != 400 || code != "invalid_request" {
		t.Fatalf("absent-timestamp hello: got (%d, %q), want (400, invalid_request)", st, code)
	}

	// Non-uint timestamp → 400 invalid_request.
	m = base()
	m["timestamp"] = "not-a-number"
	if st, code := dispatchStatusCode(t, d, buildHelloWithData(t, m), NewConnectionState()); st != 400 || code != "invalid_request" {
		t.Fatalf("string-timestamp hello: got (%d, %q), want (400, invalid_request)", st, code)
	}

	// Positive control: present uint timestamp → 200 (the check does not over-reject).
	m = base()
	m["timestamp"] = uint64(1)
	if st, code := dispatchStatusCode(t, d, buildHelloWithData(t, m), NewConnectionState()); st != 200 {
		t.Fatalf("well-formed hello with timestamp: got (%d, %q), want 200", st, code)
	}
}

// TestHalfOpenPingIsSequenceError pins the 0.8.3.22 half-open ping rule: on a
// connection that has completed hello but not authenticate (half-open), an
// unauthenticated ping is 409 connection_sequence_error from this responder (which
// implements ping). The 501 arm is for a responder that does NOT implement ping;
// go always implements it, so 409 is the only conformant answer here.
func TestHalfOpenPingIsSequenceError(t *testing.T) {
	localKP, _ := crypto.Generate()
	dialerKP, _ := crypto.Generate()
	d := newF12Dispatcher(t, localKP)

	cstate := f12Hello(t, d, dialerKP) // Phase -> awaiting_authenticate (half-open)
	if cstate.Phase != "awaiting_authenticate" {
		t.Fatalf("precondition: expected half-open (awaiting_authenticate), got %q", cstate.Phase)
	}

	pingEnt, err := types.ExecuteData{
		RequestID: "connect-ping-halfopen",
		URI:       connectPath,
		Operation: "ping",
		Params:    cbor.RawMessage(nil),
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	env := entity.NewEnvelope(pingEnt, nil)
	if st, code := dispatchStatusCode(t, d, env, cstate); st != 409 || code != "connection_sequence_error" {
		t.Fatalf("half-open ping: got (%d, %q), want (409, connection_sequence_error)", st, code)
	}
}
