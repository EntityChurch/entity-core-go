package protocol

import (
	"bytes"
	"testing"

	"github.com/mr-tron/base58"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// PROPOSAL-POST-0.8.3.24 X-6 (check-set C-16): a hello peer_id with Ed25519's
// canonical hash_type and a wrong digest length decodes (decode_peer_id checks
// no form), so §4.7 step 4 does not fire; it is a value in a form §1.5 does not
// admit, which is step 7 → 400 unsupported_key_type. go checked key_type and
// hash_type at step 7 but not the length in_declared_form fixes (0.8.3.24), and
// completed hello with Base58(01 00 ‖ 33 B) until 2026-10-05.
func TestX6_HelloWrongLengthPeerIDIs400UnsupportedKeyType(t *testing.T) {
	d, _ := rev3Harness(t)
	for _, n := range []int{31, 33} {
		badPID := base58.Encode(append([]byte{crypto.KeyTypeEd25519, crypto.HashTypeIdentity}, bytes.Repeat([]byte{0x44}, n)...))
		if _, err := crypto.PeerID(badPID).Decode(); err != nil {
			t.Fatalf("fixture must decode: %v", err)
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
			t.Fatalf("%d-byte Ed25519 peer_id at hello: got %d/%q, want 400/unsupported_key_type", n, st, code)
		}
	}
}
