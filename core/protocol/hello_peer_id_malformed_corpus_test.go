package protocol

import (
	"bytes"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/mr-tron/base58"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// peerIDCorpus is every shape a `peer_id` field can take that is not a peer-id
// this peer can verify, with the §4.7 code each MUST get. Step 4 (structure,
// 400 invalid_request) is "decode_peer_id (§7.4) cannot decode it"; step 7 at
// hello / §4.6 step 0 at authenticate (400 unsupported_key_type) is "it decodes
// and names no key this version admits".
//
// Until 2026-10-06 go's hello answered 200 to every step-4 row, to 0xFF and to
// the absent field: its step-7 check ran inside `if Decode() == nil` and nothing
// refused on the other branch. authenticate answered them 401 identity_mismatch.
// A check that runs only when decoding succeeds must refuse when it fails; this
// corpus is the gate for that, at both operations.
func peerIDCorpus() []struct {
	name, pid, code string
} {
	key := bytes.Repeat([]byte{0x44}, 32)
	b58 := func(prefix ...byte) string { return base58.Encode(append(prefix, key...)) }
	return []struct{ name, pid, code string }{
		{"absent", "", "invalid_request"},
		{"not Base58", "0OIl-not-base58", "invalid_request"},
		{"truncated key_type varint", base58.Encode([]byte{0x81}), "invalid_request"},
		{"empty digest", base58.Encode([]byte{0x01, 0x00}), "invalid_request"},
		{"non-minimal key_type varint 81 00 (Y-2)", b58(0x81, 0x00, 0x00), "invalid_request"},
		{"non-minimal hash_type varint 80 00 (Y-2)", b58(0x01, 0x80, 0x00), "invalid_request"},
		{"ten-byte varint (Y-2)", b58(0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00, 0x00), "invalid_request"},
		{"key_type 0xFF (decodes; reserved)", b58(0xFF, 0x01, 0x01), "unsupported_key_type"},
		{"key_type 0x100 (decodes; above a byte)", b58(0x80, 0x02, 0x01), "unsupported_key_type"},
		{"key_type 0x03 (allocated, not implemented here)", b58(0x03, 0x01), "unsupported_key_type"},
		{"Ed25519 wrong length (X-6)", base58.Encode(append([]byte{0x01, 0x00}, bytes.Repeat([]byte{0x44}, 33)...)), "unsupported_key_type"},
	}
}

func TestHelloPeerIDMalformedCorpus(t *testing.T) {
	d, _ := rev3Harness(t)
	for _, c := range peerIDCorpus() {
		t.Run(c.name, func(t *testing.T) {
			h := types.HelloData{
				PeerID:      c.pid,
				Nonce:       make([]byte, 32),
				Protocols:   []string{"entity-core/1.0"},
				HashFormats: []string{"ecfv1-sha256"},
				KeyTypes:    DefaultAdvertisedKeyTypes(),
			}
			st, code := statusOf(t, d, helloEnvelopeInFormat(t, h, hash.AlgorithmSHA256), NewConnectionState())
			if st != 400 || code != c.code {
				t.Fatalf("hello peer_id %q: got %d/%q, want 400/%q", c.pid, st, code, c.code)
			}
		})
	}
}

func TestAuthenticatePeerIDMalformedCorpus(t *testing.T) {
	d, _ := rev3Harness(t)
	signer, _ := crypto.Generate()
	for _, c := range peerIDCorpus() {
		t.Run(c.name, func(t *testing.T) {
			// A real hello first, so authenticate is in its permitted state with a
			// live nonce and reaches §4.7 step 4.
			cs := NewConnectionState()
			hello, _, err := CreateHelloExecute(signer, nil)
			if err != nil {
				t.Fatal(err)
			}
			if st, code := statusOf(t, d, hello, cs); st != 200 {
				t.Fatalf("setup hello: %d/%q", st, code)
			}
			auth := authenticateWithPeerID(t, signer, cs.OurNonce, c.pid)
			st, code := statusOf(t, d, auth, cs)
			if st != 400 || code != c.code {
				t.Fatalf("authenticate peer_id %q: got %d/%q, want 400/%q", c.pid, st, code, c.code)
			}
			if cs.Completed {
				t.Fatal("connection established on a refused authenticate")
			}
		})
	}
}

// Plain hello with a malformed nonce / undecodable params is step 4 too.
func TestHelloAbsentNonceIs400InvalidRequest(t *testing.T) {
	d, _ := rev3Harness(t)
	signer, _ := crypto.Generate()
	h := types.HelloData{
		PeerID:      string(signer.PeerID()),
		Protocols:   []string{"entity-core/1.0"},
		HashFormats: []string{"ecfv1-sha256"},
		KeyTypes:    DefaultAdvertisedKeyTypes(),
	}
	if st, code := statusOf(t, d, helloEnvelopeInFormat(t, h, hash.AlgorithmSHA256), NewConnectionState()); st != 400 || code != "invalid_request" {
		t.Fatalf("hello without nonce: got %d/%q, want 400/invalid_request", st, code)
	}
}

// authenticateWithPeerID is buildAuthenticateMismatch with the claimed peer_id
// as a raw string, so a value no keypair produces can be presented.
func authenticateWithPeerID(t *testing.T, signKP crypto.Keypair, nonce []byte, peerID string) entity.Envelope {
	t.Helper()
	authEntity, err := types.AuthenticateData{
		PeerID:    peerID,
		PublicKey: signKP.PublicKeyBytes(),
		KeyType:   "ed25519",
		Nonce:     nonce,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	signIdentity, err := signKP.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	sigEntity, err := types.SignatureData{
		Target:    authEntity.ContentHash,
		Signer:    signIdentity.ContentHash,
		Algorithm: "ed25519",
		Signature: signKP.Sign(authEntity.ContentHash.Bytes()),
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	paramsRaw, err := ecf.Encode(authEntity)
	if err != nil {
		t.Fatal(err)
	}
	execEntity, err := types.ExecuteData{
		RequestID: "connect-authenticate",
		URI:       connectPath,
		Operation: "authenticate",
		Params:    cbor.RawMessage(paramsRaw),
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return entity.NewEnvelope(execEntity, map[hash.Hash]entity.Entity{
		signIdentity.ContentHash: signIdentity,
		sigEntity.ContentHash:    sigEntity,
	})
}
