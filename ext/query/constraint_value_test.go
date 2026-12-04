package query

import (
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// TestQueryConstraintValueUnderstood pins core rev 6 S-13: type_scope is an
// id-scope whose every field query understands; an unknown one inside it makes
// the entry unreadable rather than being dropped by the decoder.
func TestQueryConstraintValueUnderstood(t *testing.T) {
	h := &Handler{}
	enc := func(v any) cbor.RawMessage { b, _ := cbor.Marshal(v); return b }
	for _, tc := range []struct {
		name string
		key  string
		v    any
		want bool
	}{
		{"max_results", "max_results", 5, true},
		{"max_results, wrong shape", "max_results", "5", false},
		{"type_scope include/exclude", "type_scope", map[string]any{"include": []string{"app/*"}, "exclude": []string{"app/secret"}}, true},
		{"type_scope unknown field", "type_scope", map[string]any{"include": []string{"app/*"}, "pin": "x"}, false},
		{"type_scope include not a list", "type_scope", map[string]any{"include": "app/*"}, false},
		{"undeclared key", "region", 1, false},
	} {
		if got := h.ConstraintValueUnderstood(tc.key, enc(tc.v)); got != tc.want {
			t.Errorf("%s: understood=%v, want %v", tc.name, got, tc.want)
		}
	}
}
