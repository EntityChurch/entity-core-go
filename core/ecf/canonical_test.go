package ecf

import (
	"errors"
	"testing"

	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
)

// TestRequireCanonical pins ENTITY-CBOR-ENCODING §1.11/§9.2/§6.3 (0.8.2.27;
// 0.8.3.23): every non-canonical ECF encoding is refused, not only tags. Each
// non-canonical case is a hand-built CBOR item; each canonical case is what the
// canonical encoder (CoreDetEncOptions) produces for the same value.
func TestRequireCanonical(t *testing.T) {
	nonCanonical := []struct {
		name  string
		bytes []byte
	}{
		{"tag at top level (tag 0)", []byte{0xc0, 0x00}},
		{"tag 55799 self-describe", []byte{0xd9, 0xd9, 0xf7, 0x00}},
		{"tag nested in array", []byte{0x81, 0xc0, 0x00}},
		{"tag nested in map value", []byte{0xa1, 0x61, 0x61, 0xc0, 0x00}},
		{"indefinite-length array", []byte{0x9f, 0x00, 0xff}},
		{"indefinite-length map", []byte{0xbf, 0x61, 0x61, 0x00, 0xff}},
		{"indefinite-length string", []byte{0x7f, 0x61, 0x61, 0xff}},
		{"non-minimal uint (1 in 1-byte form)", []byte{0x18, 0x01}},
		{"non-minimal uint (23 in 1-byte form)", []byte{0x18, 0x17}},
		{"non-minimal uint (255 in 2-byte form)", []byte{0x19, 0x00, 0xff}},
		{"non-minimal string length", []byte{0x78, 0x01, 0x61}},
		{"map keys out of order", []byte{0xa2, 0x61, 0x62, 0x00, 0x61, 0x61, 0x00}},
		{"duplicate map key", []byte{0xa2, 0x61, 0x61, 0x00, 0x61, 0x61, 0x01}},
		{"non-shortest float (1.5 as float64)", []byte{0xfb, 0x3f, 0xf8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
		{"non-shortest float (1.5 as float32)", []byte{0xfa, 0x3f, 0xc0, 0x00, 0x00}},
	}
	for _, tc := range nonCanonical {
		if err := RequireCanonical(tc.bytes); !errors.Is(err, ecerrors.ErrNonCanonicalECF) {
			t.Errorf("%s: want ErrNonCanonicalECF, got %v", tc.name, err)
		}
	}

	canonical := []struct {
		name  string
		bytes []byte
	}{
		{"small uint inline", []byte{0x17}},                                  // 23
		{"uint 24 minimal", []byte{0x18, 0x18}},                              // 24 in 1-byte (minimal)
		{"uint 256 minimal", []byte{0x19, 0x01, 0x00}},                       // 256 in 2-byte (minimal)
		{"sorted map", []byte{0xa2, 0x61, 0x61, 0x00, 0x61, 0x62, 0x01}},     // {"a":0,"b":1}
		{"text string", []byte{0x63, 0x61, 0x62, 0x63}},                      // "abc"
		{"canonical float16 (1.5)", []byte{0xf9, 0x3e, 0x00}},                // shortest form of 1.5
		{"nested sorted map in array", []byte{0x81, 0xa1, 0x61, 0x61, 0x00}}, // [{"a":0}]
		{"false/true/null", []byte{0x83, 0xf4, 0xf5, 0xf6}},                  // [false,true,null]
	}
	for _, tc := range canonical {
		if err := RequireCanonical(tc.bytes); err != nil {
			t.Errorf("%s: want nil (canonical), got %v", tc.name, err)
		}
	}
}

// TestRequireCanonicalBoundsRecursion is the remote-DoS regression (go's own,
// found reconciling the cohort's 0.8.3.23 builds; entity-core-py measured the
// same shape, ROUTING-2026-10-02-a §4.1). RequireCanonical runs on the RAW
// receive bytes BEFORE Decode (0.8.3.23 moved the whole-frame check to the
// boundary), so the decoder's nesting cap does not protect the scan; an unbounded
// recursive scan of a sender-chosen depth overflows the goroutine stack and
// crashes the whole process, pre-auth. A frame nested far past the decoder's
// limit must DEFER without recursing into it — bounded work, no crash — leaving
// Decode to reject it as malformed. A regression here crashes the test binary
// (the stack overflow is fatal, not catchable), which is itself the signal.
func TestRequireCanonicalBoundsRecursion(t *testing.T) {
	// ~1 MB of nested 1-element arrays (0x81), then a 0 — pre-fix this drove
	// ~1M stack frames. Post-fix the scan defers past maxScanDepth, returning
	// in O(maxScanDepth) with no error (over-deep is Decode's malformedness,
	// not a canonicity fault).
	const depth = 1_000_000
	deepArr := make([]byte, depth+1)
	for i := 0; i < depth; i++ {
		deepArr[i] = 0x81 // array(1)
	}
	deepArr[depth] = 0x00 // innermost element: uint 0
	if err := RequireCanonical(deepArr); err != nil {
		t.Fatalf("over-deep array frame: want nil (defer to decoder), got %v", err)
	}

	// Same via maps ({0: {0: {...}}}) — the other recursive arm.
	deepMap := make([]byte, 0, 2*depth+1)
	for i := 0; i < depth; i++ {
		deepMap = append(deepMap, 0xa1, 0x00) // map(1), key 0
	}
	deepMap = append(deepMap, 0x00) // innermost value: uint 0
	if err := RequireCanonical(deepMap); err != nil {
		t.Fatalf("over-deep map frame: want nil (defer to decoder), got %v", err)
	}

	// The defer is safe only because Decode is the authority on the over-deep
	// frame and REJECTS it: the receive boundary answers 400 invalid_request,
	// never admits it. If Decode ever accepted it, the defer would be a hole.
	var v interface{}
	if err := Decode(deepArr, &v); err == nil {
		t.Fatalf("over-deep frame: Decode accepted it — the scan's defer would be an admission hole")
	}

	// No canonicity hole BELOW the cap: a canonical frame nested well within the
	// decoder's limit is fully scanned and passes (and Decode accepts it), and the
	// SAME depth with a non-canonical innermost item is still refused — the cap
	// does not defer early inside the legal range.
	const legal = 28 // < maxScanDepth and < MaxNestedLevels
	okDeep := make([]byte, 0, legal+1)
	for i := 0; i < legal; i++ {
		okDeep = append(okDeep, 0x81)
	}
	okDeep = append(okDeep, 0x00)
	if err := RequireCanonical(okDeep); err != nil {
		t.Fatalf("canonical %d-deep frame: want nil, got %v", legal, err)
	}
	if err := Decode(okDeep, &v); err != nil {
		t.Fatalf("canonical %d-deep frame: Decode rejected it (%v) — the scan must cover everything Decode accepts", legal, err)
	}
	badDeep := make([]byte, 0, legal+2)
	for i := 0; i < legal; i++ {
		badDeep = append(badDeep, 0x81)
	}
	badDeep = append(badDeep, 0x18, 0x01) // non-minimal uint 1 at the bottom
	if err := RequireCanonical(badDeep); !errors.Is(err, ecerrors.ErrNonCanonicalECF) {
		t.Fatalf("non-canonical item %d-deep: want ErrNonCanonicalECF, got %v", legal, err)
	}
}

// TestRequireCanonicalAcceptsEncoderOutput is the no-false-positive guard: every
// value the canonical encoder produces MUST pass RequireCanonical, or go would
// reject its own traffic. Mutation witness: flip the key-order comparison to
// length-first and the multi-key maps below reject.
func TestRequireCanonicalAcceptsEncoderOutput(t *testing.T) {
	values := []interface{}{
		uint64(0), uint64(23), uint64(24), uint64(255), uint64(256), uint64(65536),
		"", "a", "uri", "a longer string value here",
		[]byte{0x00, 0x01, 0x02},
		1.5, 3.14159, 1e300, float64(0),
		map[string]interface{}{"b": 1, "a": 2, "uri": "x", "build_test": "y"},
		[]interface{}{uint64(1), "two", map[string]interface{}{"z": 1, "a": 2}},
		true, false, nil,
	}
	for i, v := range values {
		enc, err := Encode(v)
		if err != nil {
			t.Fatalf("value %d: encode: %v", i, err)
		}
		if err := RequireCanonical(enc); err != nil {
			t.Errorf("value %d (%v): encoder output rejected by RequireCanonical: %v", i, v, err)
		}
	}
}
