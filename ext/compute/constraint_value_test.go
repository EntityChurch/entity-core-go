package compute

import (
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// TestComputeConstraintValueUnderstood pins core rev 6 S-13 (SA-PY-75): every
// field of system/compute is one compute enforces, and of the shape it reads.
func TestComputeConstraintValueUnderstood(t *testing.T) {
	h := &Handler{}
	enc := func(v any) cbor.RawMessage { b, _ := cbor.Marshal(v); return b }
	for _, tc := range []struct {
		name string
		v    any
		want bool
	}{
		{"known fields", map[string]any{"max_compute_operations": 10, "max_compute_depth": 2}, true},
		{"empty map", map[string]any{}, true},
		{"unknown field", map[string]any{"max_compute_depth": 2, "max_compute_fanout": 1}, false},
		{"known field, wrong shape", map[string]any{"max_compute_depth": "2"}, false},
		{"negative", map[string]any{"max_compute_depth": -1}, false},
		{"not a map", 3, false},
	} {
		if got := h.ConstraintValueUnderstood("system/compute", enc(tc.v)); got != tc.want {
			t.Errorf("%s: understood=%v, want %v", tc.name, got, tc.want)
		}
	}
	if h.ConstraintValueUnderstood("max_results", enc(1)) {
		t.Error("compute declares no other key")
	}
}
