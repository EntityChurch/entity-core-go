package capability

import (
	"crypto/sha256"
	"strings"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"

	"github.com/mr-tron/base58"
)

// POL-DF-6 (invalid peer_pattern) — P-8 (PROPOSAL-POST-0.8.3.23 §1 P-8): a
// peer_pattern that is none of the three §6.2 forms is refused with a code §4.7
// admits, never the no-such-spec `invalid_peer_pattern`. A value that is not a
// peer-id at all is `invalid_request`; a Base58 value that decodes as a peer-id
// in a non-canonical form is `unsupported_key_type`.
func TestPOLDF6_ValidatePeerPattern_InvalidRejected(t *testing.T) {
	cases := []struct {
		name     string
		pattern  string
		wantCode string
	}{
		{"empty", "", "invalid_request"},
		{"glob_star", "*", "invalid_request"},
		{"glob_in_hex", "ab*ef", "invalid_request"},
		{"short_lowercase_hex", "deadbeef", "invalid_request"},
		// X-7 step 3: a non-empty all-lowercase-hex value is decided by the hex
		// rule, even when it would also decode as Base58. 60 'a' decodes as a
		// peer-id-shaped value and was unsupported_key_type before X-7.
		{"lowercase_hex_that_also_decodes_X7", strings.Repeat("a", 60), "invalid_request"},
		// X-7 step 4: not hex, decodes as a peer-id in a form §1.5 does not
		// admit — the 44-character Base58(01 00 ‖ 31 B) case (C-17).
		{"ed25519_31_byte_digest_X7", base58.Encode(append([]byte{0x01, 0x00}, make([]byte, 31)...)), "unsupported_key_type"},
		// X-1 / C-17: 66 lowercase hex not starting "00" can never match a
		// floor identity hash. go ACCEPTED it before X-7.
		{"hex66_without_00_prefix_X1", "01" + strings.Repeat("ab", 32), "invalid_request"},
		// X-7: the hex-form width is not tested before the alphabet. 66 'z' is
		// not hex, and it decodes as a peer-id-shaped value, so step 4 decides it
		// — the code a `peers` scope gives the same bytes (§3.6). It was
		// invalid_request before X-7.
		{"non_hex_at_hex_length_X7", strings.Repeat("z", 66), "unsupported_key_type"},
		// RT-14: path segments are lowercase-hex-normative, so an uppercase
		// A-F at hex length is NOT a canonical identity hash (isHexChar
		// lowercase-only, arch F6 / ROUTING-2026-08-17-f §4).
		{"uppercase_hex_at_hex_length", strings.Repeat("0A", 33), "invalid_request"},
		// U-2 (0.8.3.24 §6.2): the SHA-384 hex width on a peer whose identity
		// hashes are floor-authored (§4.5a item 1a) can never match. Zero-free,
		// so it would decode as Base58 if the hex test did not run first.
		{"sha384_width_hex_U2", strings.Repeat("ab", 49), "invalid_request"},
		{"sha384_width_hex_with_zeros_U2", strings.Repeat("0a", 49), "invalid_request"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, err := validatePeerPattern(tc.pattern)
			if err == nil {
				t.Fatalf("validatePeerPattern(%q): want error, got nil", tc.pattern)
			}
			if code == "invalid_peer_pattern" {
				t.Fatalf("validatePeerPattern(%q): emitted the no-such-spec invalid_peer_pattern (P-8)", tc.pattern)
			}
			if code != tc.wantCode {
				t.Fatalf("validatePeerPattern(%q): code = %q, want %q", tc.pattern, code, tc.wantCode)
			}
		})
	}
}

// POL-DF accepted shapes (the dual-form expansion): hex, Base58, default — each
// returns an empty code and no error.
func TestValidatePeerPattern_AcceptedShapes(t *testing.T) {
	hex66 := "00" + strings.Repeat("0a", 32) // X-1: "00" + 64 lowercase hex
	if code, err := validatePeerPattern(hex66); err != nil || code != "" {
		t.Fatalf("validatePeerPattern(hex66): code=%q err=%v", code, err)
	}
	if code, err := validatePeerPattern("default"); err != nil || code != "" {
		t.Fatalf("validatePeerPattern(default): code=%q err=%v", code, err)
	}
	kp, _ := crypto.Generate()
	pid := string(kp.PeerID())
	if code, err := validatePeerPattern(pid); err != nil || code != "" {
		t.Fatalf("validatePeerPattern(Base58 PeerID): code=%q err=%v", code, err)
	}

	// SHA-256-form PeerID: 0.8.3.21 withdrew the wire-acceptance carve-out. §1.5
	// admits ONE form per key_type, so the SHA-256 form of an Ed25519 key is not a
	// peer-id. P-8: it DECODES as a peer-id (wrong form), so the refusal code is
	// unsupported_key_type — not invalid_request and not invalid_peer_pattern.
	sum := sha256.Sum256(kp.PublicKey)
	sha256PidBytes := append([]byte{crypto.KeyTypeEd25519, crypto.HashTypeSHA256}, sum[:]...)
	sha256Pid := crypto.PeerID(base58.Encode(sha256PidBytes))
	code, err := validatePeerPattern(string(sha256Pid))
	if err == nil {
		t.Fatalf("validatePeerPattern(SHA-256 PeerID): want rejection under 0.8.3.21, got nil")
	}
	if code != "unsupported_key_type" {
		t.Fatalf("validatePeerPattern(SHA-256 PeerID): code = %q, want unsupported_key_type (P-8)", code)
	}
}
