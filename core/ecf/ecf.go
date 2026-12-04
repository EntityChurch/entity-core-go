package ecf

import (
	"github.com/fxamacker/cbor/v2"
)

// MaxNestedLevels is the maximum CBOR nesting depth the decoder accepts (arrays,
// maps and tags combined). It is fxamacker's own default made explicit here
// because RequireCanonical's scanner (core/ecf/canonical.go) MUST bound its
// recursion to the same limit: RequireCanonical runs on the RAW receive bytes
// BEFORE Decode (0.8.3.23 moved the whole-frame check to the boundary), so the
// decoder's cap does not protect the scanner, and an unbounded recursive scan of
// a sender-chosen depth is a remote stack-overflow DoS. Keep the decoder and the
// scanner coupled through this one constant.
const MaxNestedLevels = 32

// EncMode is the package-level deterministic CBOR encoder configured per
// RFC 8949 §4.2 (Entity Canonical Form).
var EncMode cbor.EncMode

// DecMode is the package-level CBOR decoder.
var DecMode cbor.DecMode

func init() {
	var err error
	EncMode, err = cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		panic("ecf: failed to create deterministic enc mode: " + err.Error())
	}
	DecMode, err = cbor.DecOptions{MaxNestedLevels: MaxNestedLevels}.DecMode()
	if err != nil {
		panic("ecf: failed to create dec mode: " + err.Error())
	}
}

// Encode serializes v to deterministic CBOR (ECF).
func Encode(v interface{}) ([]byte, error) {
	return EncMode.Marshal(v)
}

// Wellformed reports whether data is exactly one RFC 8949 well-formed CBOR item,
// within the received nesting bound (MaxNestedLevels — ENTITY-CORE-PROTOCOL
// §4.10(d)). Syntax only: it does not interpret built-in tags, so a tag over the
// wrong content type is well-formed (and refused by RequireCanonical as a tag).
// Run it before RequireCanonical, which assumes well-formed input.
func Wellformed(data []byte) error {
	return DecMode.Wellformed(data)
}

// Decode deserializes CBOR data into v.
func Decode(data []byte, v interface{}) error {
	return DecMode.Unmarshal(data, v)
}

// hashableMap is the two-key CBOR map {data, type} used for hash computation.
// Keys are sorted per ECF: "data" (4 chars) before "type" (4 chars) — same
// encoded length, "data" < "type" lexicographically.
type hashableMap struct {
	Data cbor.RawMessage `cbor:"data"`
	Type string          `cbor:"type"`
}

// EncodeHashable encodes the {data, type} map for content hash computation.
// The data field is embedded as raw CBOR bytes (not re-encoded).
func EncodeHashable(entityType string, data cbor.RawMessage) ([]byte, error) {
	return EncMode.Marshal(hashableMap{
		Data: data,
		Type: entityType,
	})
}
