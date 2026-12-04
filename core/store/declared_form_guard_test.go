package store

import (
	"bytes"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
)

// P-3 / U-1 (ENTITY-CORE-PROTOCOL 0.8.3.24 §5.4 validate_absolute_path, check-set
// requirements C-4 and C-12). A first segment of a key_type with a DECLARED form
// (§1.5's canonical-form table: 0x01–0x0A, 0xFE) that is not in that form is
// refused; one with no declared form stays addressable (§1.4). "In that form"
// includes the digest length.
func TestDeclaredFormPathGuard(t *testing.T) {
	seg := func(kt, ht byte, n int) string {
		return crypto.Base58EncodeForTests(append([]byte{kt, ht}, bytes.Repeat([]byte{0x11}, n)...))
	}
	cases := []struct {
		name    string
		segment string
		refused bool
	}{
		{"Ed25519 canonical (control)", seg(0x01, 0x00, 32), false},
		{"Ed25519 SHA-256 form", seg(0x01, 0x01, 32), true},
		{"Ed25519 canonical hash_type, 4-byte digest (U-1)", seg(0x01, 0x00, 4), true},
		{"Ed448 canonical (control)", seg(0x02, 0x01, 32), false},
		{"Ed448 canonical hash_type, 31-byte digest (U-1)", seg(0x02, 0x01, 31), true},
		{"reserved ML-DSA-44 canonical (control)", seg(0x05, 0x01, 32), false},
		{"reserved ML-DSA-44 identity form (new at 0.8.3.24)", seg(0x05, 0x00, 32), true},
		{"reserved secp256k1 canonical, 33 bytes (control)", seg(0x09, 0x00, 33), false},
		{"reserved secp256k1, 32 bytes (U-1)", seg(0x09, 0x00, 32), true},
		{"no declared form 0x0B: addressable (C-4)", seg(0x0B, 0x00, 32), false},
		{"no declared form 0x00 + 0x38: the check set's foreign fixture", "1HtVqLgPqkScVxjVN8VFGFiH7T2P3aSDwJxQ8DGEoooo2z", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateAbsolutePath("/" + tc.segment + "/data/x")
			if tc.refused && err == nil {
				t.Fatalf("segment %s: want refused, got addressable", tc.segment)
			}
			if !tc.refused && err != nil {
				t.Fatalf("segment %s: want addressable, got %v", tc.segment, err)
			}
		})
	}
}

// U-1 at the peer-id predicate (C-12): a canonical hash_type with the wrong digest
// length is not a peer-id, so it is refused at mint and satisfies nothing in a
// received grant.
func TestIsCanonicalPeerID_DigestLength(t *testing.T) {
	short := crypto.PeerID(crypto.Base58EncodeForTests(append([]byte{0x01, 0x00}, 1, 2, 3, 4)))
	if crypto.IsCanonicalPeerID(short) {
		t.Fatal("Base58(0x01 0x00 ‖ 4 bytes) must not be a canonical peer-id")
	}
	kp, _ := crypto.Generate()
	if !crypto.IsCanonicalPeerID(kp.PeerID()) {
		t.Fatal("control: a generated peer-id must be canonical")
	}
}
