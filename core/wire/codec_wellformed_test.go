package wire

import (
	"bytes"
	"errors"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
)

// TestDecodeFrame_WellformednessDecidesTheCode pins ENTITY-CBOR-ENCODING §9.2's
// line (1.11): NOT well-formed → 400 invalid_request (ErrEnvelopeDecode);
// well-formed but not ECF → 400 non_canonical_ecf (ErrNonCanonicalECF).
//
// The rows marked "was non_canonical" are the ones go got wrong while the
// canonical scan ran BEFORE the well-formedness check: the first fault in byte
// order picked the code.
func TestDecodeFrame_WellformednessDecidesTheCode(t *testing.T) {
	deep := append(bytes.Repeat([]byte{0x81}, 50000), 0x00)

	cases := []struct {
		name      string
		frame     []byte
		malformed bool // true → ErrEnvelopeDecode; false → ErrNonCanonicalECF
	}{
		// not well-formed
		{"stray break (was non_canonical)", []byte{0xff}, true},
		{"ai 31 on major 0 (was non_canonical)", []byte{0x1f}, true},
		{"ai 31 on major 6 (was non_canonical)", []byte{0xdf}, true},
		{"truncated after a tag head (was non_canonical)", []byte{0xc0}, true},
		{"truncated after a tag head, nested (was non_canonical)", []byte{0x81, 0xc1}, true},
		{"tag then a later truncation (was non_canonical)", []byte{0x82, 0xc1, 0x00}, true},
		{"undefined then a stray break (was non_canonical)", []byte{0x82, 0xf7, 0xff}, true},
		{"reserved ai 28", []byte{0x1c}, true},
		{"two-byte simple below 32", []byte{0xf8, 0x00}, true},
		{"nesting past the §4.10(d) bound", deep, true},
		// well-formed, not ECF
		{"tag over a well-formed item", []byte{0xc1, 0x00}, false},
		{"tag over the wrong content type", []byte{0xc1, 0x61, 0x61}, false},
		{"undefined", []byte{0xf7}, false},
		{"two-byte unassigned simple 32", []byte{0xf8, 0x20}, false},
		{"indefinite-length array", []byte{0x9f, 0x00, 0xff}, false},
		{"non-minimal integer", []byte{0x18, 0x01}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DecodeFrame(tc.frame)
			if err == nil {
				t.Fatalf("frame %x accepted", tc.frame)
			}
			isDecode := errors.Is(err, ecerrors.ErrEnvelopeDecode)
			isCanon := errors.Is(err, ecerrors.ErrNonCanonicalECF)
			if tc.malformed && (!isDecode || isCanon) {
				t.Fatalf("frame %x: want ErrEnvelopeDecode (400 invalid_request), got %v", tc.frame, err)
			}
			if !tc.malformed && (!isCanon || isDecode) {
				t.Fatalf("frame %x: want ErrNonCanonicalECF (400 non_canonical_ecf), got %v", tc.frame, err)
			}
		})
	}
}

// executeFrame builds an EXECUTE-shaped envelope whose root data carries
// request_id plus a uri holding uriValue, and optionally an included map whose
// one key is includedKey.
func executeFrame(t *testing.T, uriValue interface{}, includedKey interface{}) []byte {
	t.Helper()
	rootData, err := ecf.Encode(map[string]interface{}{"request_id": "rq-7", "uri": uriValue})
	if err != nil {
		t.Fatal(err)
	}
	root, err := entity.NewEntity("system/execute", cbor.RawMessage(rootData))
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]interface{}{"root": root}
	if includedKey != nil {
		env["included"] = map[interface{}]interface{}{includedKey: uint64(1)}
	}
	frame, err := ecf.Encode(env)
	if err != nil {
		t.Fatal(err)
	}
	return frame
}

func recoveredRequestID(t *testing.T, env entity.Envelope) string {
	t.Helper()
	var d struct {
		RequestID string `cbor:"request_id"`
	}
	if err := ecf.Decode(env.Root.Data, &d); err != nil {
		t.Fatalf("recovered root data does not decode: %v", err)
	}
	return d.RequestID
}

// TestDecodeFrame_RefusedFrameKeepsItsRequestID pins §4.11's "correlated by
// request_id where available": a request_id that is present at the root must
// survive a refusal whose cause sits elsewhere in the frame. Otherwise the
// coded refusal goes out uncorrelated and the sender waits to its deadline.
func TestDecodeFrame_RefusedFrameKeepsItsRequestID(t *testing.T) {
	t.Run("unassigned simple in a typed root field", func(t *testing.T) {
		env, err := DecodeFrame(executeFrame(t, cbor.SimpleValue(32), nil))
		if !errors.Is(err, ecerrors.ErrNonCanonicalECF) {
			t.Fatalf("want ErrNonCanonicalECF, got %v", err)
		}
		if got := recoveredRequestID(t, env); got != "rq-7" {
			t.Fatalf("request_id = %q, want rq-7", got)
		}
	})
	t.Run("full envelope decode defeated by an included key", func(t *testing.T) {
		// An unassigned simple as an included-map key defeats the typed
		// map[hash.Hash]Entity decode; the root is still recoverable.
		env, err := DecodeFrame(executeFrame(t, "entity://x/system/tree", cbor.SimpleValue(32)))
		if !errors.Is(err, ecerrors.ErrNonCanonicalECF) {
			t.Fatalf("want ErrNonCanonicalECF, got %v", err)
		}
		if env.Root.Type != "system/execute" {
			t.Fatalf("root type not recovered: %q", env.Root.Type)
		}
		if got := recoveredRequestID(t, env); got != "rq-7" {
			t.Fatalf("request_id = %q, want rq-7", got)
		}
	})
}

// TestDecodeFrame_NotWellFormedAfterACompleteRootKeepsItsRequestID pins C-18
// (PROPOSAL-POST-0.8.3.24 X-9 / §4.11): a frame that is not well-formed only
// AFTER a complete EXECUTE root is still 400 invalid_request, and the root's
// request_id is available, so it is recovered for the coded refusal. A
// malformation before the root leaves nothing to recover.
func TestDecodeFrame_NotWellFormedAfterACompleteRootKeepsItsRequestID(t *testing.T) {
	rootData, err := ecf.Encode(map[string]interface{}{"request_id": "rq-18", "uri": "system/tree"})
	if err != nil {
		t.Fatal(err)
	}
	root, err := entity.NewEntity("system/execute", cbor.RawMessage(rootData))
	if err != nil {
		t.Fatal(err)
	}
	rootBytes, err := ecf.Encode(root)
	if err != nil {
		t.Fatal(err)
	}
	rootKey := []byte{0x64, 'r', 'o', 'o', 't'}
	includedKey := []byte{0x68, 'i', 'n', 'c', 'l', 'u', 'd', 'e', 'd'}
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

	for _, bad := range []struct {
		name  string
		bytes []byte
	}{{"stray break", []byte{0xff}}, {"ai 31 on major 0", []byte{0x1f}}} {
		t.Run(bad.name+" after the root", func(t *testing.T) {
			env, err := DecodeFrame(cat([]byte{0xa2}, rootKey, rootBytes, includedKey, bad.bytes))
			if !errors.Is(err, ecerrors.ErrEnvelopeDecode) {
				t.Fatalf("want ErrEnvelopeDecode (400 invalid_request), got %v", err)
			}
			if got := recoveredRequestID(t, env); got != "rq-18" {
				t.Fatalf("request_id = %q, want rq-18", got)
			}
		})
		t.Run(bad.name+" before the root", func(t *testing.T) {
			env, err := DecodeFrame(cat([]byte{0xa2}, includedKey, bad.bytes, rootKey, rootBytes))
			if !errors.Is(err, ecerrors.ErrEnvelopeDecode) {
				t.Fatalf("want ErrEnvelopeDecode, got %v", err)
			}
			if env.Root.Type != "" {
				t.Fatalf("nothing before the malformation is a root; recovered %q", env.Root.Type)
			}
		})
	}
}
