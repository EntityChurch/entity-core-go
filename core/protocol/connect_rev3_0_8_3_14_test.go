package protocol

// Conformance vectors for the handshake Revision 3 fold (ENTITY-CORE-PROTOCOL
// 0.8.3.14) and the reserved-code Revision 3 fold (0.8.3.16), driven through the
// dispatcher exactly as a wire peer would reach handleHello / handleAuthenticate.
// Each case number matches PROPOSAL-A-HANDSHAKE-REFUSES-IN-THE-ORDER-IT-CAN-KNOW
// §8.9 (cases 9–14) and PROPOSAL-A-RESERVED-CODE-IS-HELD-NOT-ALLOCATED §8.3.

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
	"github.com/mr-tron/base58"
)

// rev3Harness builds a dispatcher with a connect handler seeded, matching the
// R3a idempotency test's setup.
func rev3Harness(t *testing.T) (*Dispatcher, crypto.Keypair) {
	t.Helper()
	localKP, _ := crypto.Generate()
	ch, err := NewConnectHandler(localKP, nil)
	if err != nil {
		t.Fatal(err)
	}
	reg := handler.NewRegistry()
	reg.Register("system/protocol/connect", ch)
	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(localKP.PeerID()))
	if err := SeedHandlersFromRegistry(cs, li, reg); err != nil {
		t.Fatal(err)
	}
	return NewDispatcher(reg, cs, li, localKP, nil), localKP
}

// doHello dispatches a default hello and returns the connection state (carrying
// the server-issued nonce in OurNonce).
func doHello(t *testing.T, d *Dispatcher, kp crypto.Keypair) *ConnectionState {
	t.Helper()
	helloEnv, _, err := CreateHelloExecute(kp, nil)
	if err != nil {
		t.Fatal(err)
	}
	cstate := NewConnectionState()
	if _, err := d.DispatchEnvelope(context.Background(), helloEnv, cstate); err != nil {
		t.Fatalf("hello dispatch: %v", err)
	}
	if len(cstate.OurNonce) == 0 {
		t.Fatal("hello did not issue a nonce")
	}
	return cstate
}

// statusOf dispatches an envelope and returns the EXECUTE_RESPONSE (status, code).
func statusOf(t *testing.T, d *Dispatcher, env entity.Envelope, cstate *ConnectionState) (int, string) {
	t.Helper()
	respEnv, err := d.DispatchEnvelope(context.Background(), env, cstate)
	if err != nil {
		t.Fatalf("dispatch: %v", err)
	}
	respData, err := types.ExecuteResponseDataFromEntity(respEnv.Root)
	if err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if respData.Status == 200 {
		return 200, ""
	}
	var errEnt entity.Entity
	if err := ecf.Decode(respData.Result, &errEnt); err != nil {
		return int(respData.Status), ""
	}
	var errData types.ErrorData
	if err := ecf.Decode(errEnt.Data, &errData); err != nil {
		return int(respData.Status), ""
	}
	return int(respData.Status), errData.Code
}

// Case 10 (§8.4): an admitted authenticate consumes the live nonce whether
// accepted or refused. A refused attempt #1 (here a nonce mismatch — admitted,
// since the connection holds a live nonce) consumes it, so an otherwise-valid
// attempt #2 echoing the ORIGINAL nonce is refused 401 invalid_nonce by state.
func TestRev3_Case10_RefusedAuthenticateConsumesNonce(t *testing.T) {
	d, _ := rev3Harness(t)
	remoteKP, _ := crypto.Generate()
	cstate := doHello(t, d, remoteKP)
	issued := append([]byte(nil), cstate.OurNonce...)

	// Attempt #1: a wrong nonce → 401 invalid_nonce (mismatch), consuming the live nonce.
	wrong := append([]byte(nil), issued...)
	wrong[0] ^= 0xFF
	auth1, err := CreateAuthenticateExecute(remoteKP, wrong)
	if err != nil {
		t.Fatal(err)
	}
	if st, code := statusOf(t, d, auth1, cstate); st != 401 || code != "invalid_nonce" {
		t.Fatalf("attempt #1: got %d/%q, want 401/invalid_nonce", st, code)
	}
	if len(cstate.OurNonce) != 0 {
		t.Fatalf("nonce not consumed by the refused authenticate (OurNonce still %d bytes)", len(cstate.OurNonce))
	}

	// Attempt #2: the ORIGINAL (correct) nonce, otherwise valid → 401 invalid_nonce (state: no live nonce).
	auth2, err := CreateAuthenticateExecute(remoteKP, issued)
	if err != nil {
		t.Fatal(err)
	}
	if st, code := statusOf(t, d, auth2, cstate); st != 401 || code != "invalid_nonce" {
		t.Fatalf("attempt #2: got %d/%q, want 401/invalid_nonce (nonce was consumed)", st, code)
	}
}

// Case 12 (§8.3): an absent nonce FIELD on a half-open connection (a live nonce
// exists) is structure → 400 invalid_request, not 401.
func TestRev3_Case12_AbsentNonceFieldIs400(t *testing.T) {
	d, _ := rev3Harness(t)
	remoteKP, _ := crypto.Generate()
	cstate := doHello(t, d, remoteKP)

	// Build an authenticate with an EMPTY nonce field (signed over the empty-nonce body).
	auth, err := CreateAuthenticateExecute(remoteKP, []byte{})
	if err != nil {
		t.Fatal(err)
	}
	if st, code := statusOf(t, d, auth, cstate); st != 400 || code != "invalid_request" {
		t.Fatalf("absent nonce field: got %d/%q, want 400/invalid_request", st, code)
	}
}

// Case 11 (§8.2): a second hello is coded by state — 409 connection_sequence_error
// on a half-open connection, 409 connection_already_established on an established one.
func TestRev3_Case11_SecondHelloByState(t *testing.T) {
	d, _ := rev3Harness(t)
	remoteKP, _ := crypto.Generate()

	// Half-open: hello issued, not yet authenticated → second hello is sequence_error.
	cstate := doHello(t, d, remoteKP)
	hello2, _, err := CreateHelloExecute(remoteKP, nil)
	if err != nil {
		t.Fatal(err)
	}
	if st, code := statusOf(t, d, hello2, cstate); st != 409 || code != "connection_sequence_error" {
		t.Fatalf("second hello half-open: got %d/%q, want 409/connection_sequence_error", st, code)
	}

	// Established: complete the handshake, then a second hello is already_established.
	cstate2 := doHello(t, d, remoteKP)
	auth, err := CreateAuthenticateExecute(remoteKP, cstate2.OurNonce)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := statusOf(t, d, auth, cstate2); st != 200 {
		t.Fatalf("authenticate to establish: got %d, want 200", st)
	}
	hello3, _, err := CreateHelloExecute(remoteKP, nil)
	if err != nil {
		t.Fatal(err)
	}
	if st, code := statusOf(t, d, hello3, cstate2); st != 409 || code != "connection_already_established" {
		t.Fatalf("second hello established: got %d/%q, want 409/connection_already_established", st, code)
	}
}

// Case 14 (§8.5): a hello authored under a format this peer SUPPORTS but that is
// not the floor (ECFv1-SHA-256, 0x00) → 400 invalid_request.
func TestRev3_Case14_NonFloorHelloIs400(t *testing.T) {
	d, _ := rev3Harness(t)
	remoteKP, _ := crypto.Generate()

	helloData := types.HelloData{
		PeerID:      string(remoteKP.PeerID()),
		Nonce:       make([]byte, 32),
		Protocols:   []string{"entity-core/1.0"},
		HashFormats: []string{"ecfv1-sha256"},
		KeyTypes:    DefaultAdvertisedKeyTypes(),
	}
	env := helloEnvelopeInFormat(t, helloData, hash.AlgorithmSHA384)
	if st, code := statusOf(t, d, env, NewConnectionState()); st != 400 || code != "invalid_request" {
		t.Fatalf("non-floor hello: got %d/%q, want 400/invalid_request", st, code)
	}
}

// 0.8.3.16 §8.3: a hello whose peer_id carries an unallocated hash_type (0x02),
// every other field acceptable → 400 unsupported_key_type.
func TestRev3_0_8_3_16_UnallocatedHashTypeIs400UnsupportedKeyType(t *testing.T) {
	d, _ := rev3Harness(t)

	// Craft a peer_id wire form with key_type=Ed25519 (0x01, supported) and an
	// UNALLOCATED hash_type=0x02 (§1.5 allocates 0x00 and 0x01 only). Built inline
	// as an opaque test vector — the mint API refuses non-canonical hash_types.
	digest := make([]byte, 32)
	wire := append([]byte{crypto.KeyTypeEd25519, 0x02}, digest...) // varints are single-byte for <0x80
	badPID := base58.Encode(wire)
	// Sanity: it decodes, and its hash_type is 0x02.
	if dec, err := crypto.PeerID(badPID).Decode(); err != nil || dec.HashType != 0x02 {
		t.Fatalf("crafted peer_id setup wrong: dec=%+v err=%v", dec, err)
	}

	helloData := types.HelloData{
		PeerID:      badPID,
		Nonce:       make([]byte, 32),
		Protocols:   []string{"entity-core/1.0"},
		HashFormats: []string{"ecfv1-sha256"},
		KeyTypes:    DefaultAdvertisedKeyTypes(),
	}
	env := helloEnvelopeInFormat(t, helloData, hash.AlgorithmSHA256)
	if st, code := statusOf(t, d, env, NewConnectionState()); st != 400 || code != "unsupported_key_type" {
		t.Fatalf("unallocated hash_type hello: got %d/%q, want 400/unsupported_key_type", st, code)
	}
}

// 0.8.3.12 (reserved-code §5): an offer list naming a reserved/unknown identifier
// alongside a supported one is ACCEPTED — the reserved identifier is a value the
// peer does not support and simply does not intersect (§4.5), it is not a refusal.
// The hello negotiates the supported value and completes (200).
func TestRev3_0_8_3_12_ReservedIdentifierInOfferListAccepted(t *testing.T) {
	d, _ := rev3Harness(t)
	remoteKP, _ := crypto.Generate()

	helloData := types.HelloData{
		PeerID:    string(remoteKP.PeerID()),
		Nonce:     make([]byte, 32),
		Protocols: []string{"entity-core/1.0"},
		// A supported format first, then a reserved/unknown identifier. The peer
		// must negotiate ecfv1-sha256 and not refuse the hello for the extra name.
		HashFormats: []string{"ecfv1-sha256", "ecfv1-reserved-future-0x02"},
		// The responder's own key_type (ed25519) must be present for mutual
		// verifiability; the reserved identifier alongside it must not refuse.
		KeyTypes: []string{"ed25519", "reserved-future-keytype"},
	}
	env := helloEnvelopeInFormat(t, helloData, hash.AlgorithmSHA256)
	if st, code := statusOf(t, d, env, NewConnectionState()); st != 200 {
		t.Fatalf("hello with a reserved identifier alongside a supported one: got %d/%q, want 200 (the reserved identifier does not intersect, §4.5)", st, code)
	}
}

// helloEnvelopeInFormat builds a connect hello EXECUTE envelope whose hello
// params entity is authored under the given content_hash_format.
func helloEnvelopeInFormat(t *testing.T, helloData types.HelloData, format byte) entity.Envelope {
	t.Helper()
	rawHello, err := ecf.Encode(helloData)
	if err != nil {
		t.Fatal(err)
	}
	helloEntity, err := entity.NewEntityFormat(format, types.TypeHello, cbor.RawMessage(rawHello))
	if err != nil {
		t.Fatal(err)
	}
	paramsRaw, err := ecf.Encode(helloEntity)
	if err != nil {
		t.Fatal(err)
	}
	execData := types.ExecuteData{
		RequestID: "connect-hello-test",
		URI:       connectPath,
		Operation: "hello",
		Params:    cbor.RawMessage(paramsRaw),
	}
	execEntity, err := execData.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return entity.NewEnvelope(execEntity, nil)
}
