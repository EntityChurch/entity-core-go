package storagesubstitutesources

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/hash"
)

// TestConsultConstraintsFailClosed_K29 (core rev 3 S-13): the consult-cap's
// constraints are enforced or refused, never skipped. `source_peer_id` is
// enforced; EXTENSION-SUBSTITUTE §7's `substitute_types`, which go does not yet
// enforce, and any undefined key, are refused. Until 2026-10-06 both passed
// through, so a consult-cap narrowed by them was as wide as one without.
func TestConsultConstraintsFailClosed_K29(t *testing.T) {
	src := hash.Hash{Digest: [64]byte{0x11}}
	other := hash.Hash{Digest: [64]byte{0x22}}
	enc := func(m map[string]any) []byte {
		b, err := ecf.Encode(m)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, tc := range []struct {
		name    string
		raw     []byte
		claimed hash.Hash
		deny    bool
	}{
		{"no constraints", nil, src, false},
		{"source_peer_id matches", enc(map[string]any{"source_peer_id": src}), src, false},
		{"source_peer_id differs", enc(map[string]any{"source_peer_id": src}), other, true},
		{"substitute_types (not enforced here) denies", enc(map[string]any{"substitute_types": []string{"http"}}), src, true},
		{"an undefined key denies", enc(map[string]any{"region": "eu"}), src, true},
	} {
		err := enforceConsultConstraints(tc.raw, tc.claimed)
		if tc.deny != (err != nil) {
			t.Errorf("%s: err = %v, want deny=%v", tc.name, err, tc.deny)
		}
	}
}
