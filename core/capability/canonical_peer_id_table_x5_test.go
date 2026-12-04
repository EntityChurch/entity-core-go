package capability

import (
	"bytes"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/types"
)

// X-5 (PROPOSAL-POST-0.8.3.24): is_canonical_peer_id reads §1.5's tables, never
// the key types the evaluating peer implements, so two peers decide one grant's
// readability identically. go implements 0x01, 0x02 and 0xFE; 0x03 (ML-DSA-65)
// is Allocated in the seed table with a declared form, so its canonical id is a
// peer-id here too. Reserved codes (0x04–0x0A) have declared forms but are not
// allocated, and the 0xF0–0xFD experimental range is allocated with no declared
// form: neither is ever canonical.
func TestX5_IsCanonicalPeerIDReadsTheTable(t *testing.T) {
	id := func(kt, ht byte, n int) crypto.PeerID {
		pre := []byte{kt, ht}
		if kt >= 0x80 { // varint: 0xFE is two bytes on the wire
			pre = []byte{kt, 0x01, ht}
		}
		return crypto.PeerID(crypto.Base58EncodeForTests(append(pre, bytes.Repeat([]byte{0x22}, n)...)))
	}
	cases := []struct {
		name      string
		p         crypto.PeerID
		canonical bool
	}{
		{"Ed25519 canonical (control)", id(0x01, 0x00, 32), true},
		{"Ed448 canonical (control)", id(0x02, 0x01, 32), true},
		{"0xFE canonical (control)", id(0xFE, 0x01, 32), true},
		{"ML-DSA-65 canonical: allocated, not implemented at go", id(0x03, 0x01, 32), true},
		{"ML-DSA-65 identity form", id(0x03, 0x00, 32), false},
		{"ML-DSA-65 31-byte digest", id(0x03, 0x01, 31), false},
		{"ML-DSA-44 (Reserved) in its declared form", id(0x05, 0x01, 32), false},
		{"0xF5 experimental range: allocated, no declared form", id(0xF5, 0x01, 32), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := crypto.IsCanonicalPeerID(tc.p); got != tc.canonical {
				t.Fatalf("IsCanonicalPeerID(%s) = %v, want %v", tc.p, got, tc.canonical)
			}
		})
	}

	// The consequence the predicate exists for: a received grant whose
	// peers.exclude names a declared-form ML-DSA-65 id is READABLE (the
	// exclude is honoured), not void. Before X-5 it was void at go only.
	g := types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"*"}},
		Resources:  types.CapabilityScope{Include: []string{"*"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
		Peers:      &types.CapabilityScope{Include: []string{"*"}, Exclude: []string{string(id(0x03, 0x01, 32))}},
	}
	if !GrantReadable(g) {
		t.Fatal("a grant excluding a declared-form ML-DSA-65 id must be readable on every peer (X-5)")
	}
}
