package ecf

import "testing"

// P-6 (ENTITY-CORE-PROTOCOL 0.8.3.24 §4.7/§4.11; ECF 1.11 §3.5/§9.2; check-set
// requirement C-3). The invalid_request / non_canonical_ecf line is RFC 8949
// well-formedness. This drives go's actual receive order — RequireCanonical on
// the raw bytes, then Decode — and asserts which side of the line each input
// lands on. Each value sits inside a one-entry map, as a data field would.
func TestP6_WellFormednessLine(t *testing.T) {
	classify := func(b []byte) string {
		if err := RequireCanonical(b); err != nil {
			return "non_canonical_ecf"
		}
		var v interface{}
		if err := Decode(b, &v); err != nil {
			return "invalid_request"
		}
		return "admitted"
	}
	inMap := func(value ...byte) []byte { return append([]byte{0xa1, 0x61, 'v'}, value...) }
	cases := []struct {
		name  string
		frame []byte
		want  string
	}{
		// Well-formed, not ECF.
		{"undefined (f7)", inMap(0xf7), "non_canonical_ecf"},
		{"unassigned simple(0) (e0)", inMap(0xe0), "non_canonical_ecf"},
		{"unassigned simple(19) (f3)", inMap(0xf3), "non_canonical_ecf"},
		{"unassigned simple(32) (f8 20)", inMap(0xf8, 0x20), "non_canonical_ecf"},
		{"invalid UTF-8 in text", inMap(0x62, 0xc3, 0x28), "non_canonical_ecf"},
		{"duplicate map key", []byte{0xa2, 0x61, 'v', 0x01, 0x61, 'v', 0x02}, "non_canonical_ecf"},
		// Not well-formed.
		{"two-byte simple below 32 (f8 18)", inMap(0xf8, 0x18), "invalid_request"},
		{"two-byte simple below 32 (f8 1f)", inMap(0xf8, 0x1f), "invalid_request"},
		{"reserved additional info 28", inMap(0x1c), "invalid_request"},
		{"truncated text", inMap(0x63, 'a'), "invalid_request"},
		// Controls: the three ECF simple values and valid UTF-8.
		{"false", inMap(0xf4), "admitted"},
		{"true", inMap(0xf5), "admitted"},
		{"null", inMap(0xf6), "admitted"},
		{"valid UTF-8 text", inMap(0x62, 0xc3, 0xa9), "admitted"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := classify(tc.frame); got != tc.want {
				t.Fatalf("% x: %s, want %s", tc.frame, got, tc.want)
			}
		})
	}
}
