package wire

import (
	"fmt"
	"io"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
)

// WriteEnvelope ECF-encodes an envelope and writes it as a length-prefixed frame.
func WriteEnvelope(w io.Writer, env entity.Envelope) error {
	data, err := ecf.Encode(env)
	if err != nil {
		return fmt.Errorf("encode envelope: %w", err)
	}
	return WriteFrame(w, data)
}

// ReadEnvelope reads a frame, decodes the envelope, and validates all hashes.
func ReadEnvelope(r io.Reader) (entity.Envelope, error) {
	env, err := ReadEnvelopeNoValidate(r)
	if err != nil {
		return entity.Envelope{}, err
	}

	if err := env.ValidateAll(); err != nil {
		return entity.Envelope{}, fmt.Errorf("validate envelope: %w", err)
	}

	return env, nil
}

// ReadEnvelopeNoValidate reads a frame and decodes the envelope without
// validating entity hashes. Use this when the caller needs to inspect the
// envelope contents even if hashes don't match (e.g. for diagnostics).
func ReadEnvelopeNoValidate(r io.Reader) (entity.Envelope, error) {
	data, err := ReadFrame(r)
	if err != nil {
		return entity.Envelope{}, err
	}
	return DecodeFrame(data)
}

// DecodeFrame classifies and decodes one received frame's bytes. It is the
// single receive-side decode: every inbound frame reader calls it, so the two
// refusal classes cannot be ordered differently at two sites.
//
// The order is the spec's line, and it is load-bearing (ENTITY-CBOR-ENCODING
// §9.2 "not well-formed versus not canonical", 1.11; ENTITY-CORE-PROTOCOL §4.7,
// §4.10(d), §4.11):
//
//  1. WELL-FORMEDNESS FIRST → ErrEnvelopeDecode (400 invalid_request). RFC 8949
//     syntax only — truncation (including after a tag head), a reserved or
//     misplaced additional-information value, a stray break, a two-byte simple
//     value below 32 — plus the §4.10(d) nesting bound (ecf.MaxNestedLevels).
//     This is the first walk of the received bytes, and it is bounded.
//  2. THEN CANONICITY → ErrNonCanonicalECF (400 non_canonical_ecf), over bytes
//     now known to be well-formed — the precondition ecf.RequireCanonical's own
//     contract states. A tag at ANY position (§6.3, 0.8.3.23), an indefinite
//     length, a non-minimal / mis-ordered / duplicate / non-shortest encoding,
//     invalid UTF-8, undefined, an unassigned simple value. A tag over the
//     wrong content type is well-formed (the syntactic check does not
//     interpret built-in tags), so it still lands here, as the tag class.
//  3. THEN the struct decode. A failure here on well-formed canonical bytes is
//     a shape the envelope cannot take → ErrEnvelopeDecode.
//
// Until 2026-10-05 the canonical scan ran FIRST, so the first fault in byte
// order picked the code: a stray 0xff and a truncation after a tag head came
// back non_canonical_ecf, and so did any frame whose non-canonical feature
// preceded a malformation.
//
// On a canonicity refusal the returned envelope is best-effort (BestEffortRoot),
// for request_id correlation of the coded refusal (§4.11).
func DecodeFrame(data []byte) (entity.Envelope, error) {
	if werr := ecf.Wellformed(data); werr != nil {
		return wellformedPrefixRoot(data), fmt.Errorf("decode envelope: %w: %w", ecerrors.ErrEnvelopeDecode, werr)
	}
	if cerr := ecf.RequireCanonical(data); cerr != nil {
		return BestEffortEnvelope(data), cerr
	}
	var env entity.Envelope
	if err := ecf.Decode(data, &env); err != nil {
		// §4.11 (0.8.2.25): a whole frame that will not decode is the
		// "never becomes an Envelope" population — tag it so the serve loop
		// answers 400 invalid_request rather than bare-closing, and so it can
		// keep the (synchronized) connection alive for admitted in-flight work.
		return entity.Envelope{}, fmt.Errorf("decode envelope: %w: %w", ecerrors.ErrEnvelopeDecode, err)
	}
	return env, nil
}

// wellformedPrefixRoot recovers the root of a frame that is NOT well-formed, when
// the malformation lies after a complete, well-formed root (§4.11: "correlated
// by request_id where the id is available"; PROPOSAL-POST-0.8.3.24 C-18). It
// walks the top-level map one item at a time — UnmarshalFirst checks each item
// for well-formedness on its own — and stops at the first that is not. A root
// read whole before that point carries an available request_id; anything else
// returns the zero envelope, as before. Only a definite-length map with fewer
// than 24 pairs is walked: an envelope has two keys, and any other head is not
// an envelope whose root could be found.
//
// Until 2026-10-05 a not-well-formed frame was refused 400 invalid_request with
// no request_id even when its EXECUTE root had been read whole, so the sender
// waited out its deadline (found by the C-18 wire rows).
func wellformedPrefixRoot(data []byte) entity.Envelope {
	if len(data) == 0 || data[0]>>5 != 5 || data[0]&0x1f >= 24 {
		return entity.Envelope{}
	}
	pairs := int(data[0] & 0x1f)
	rest := data[1:]
	for i := 0; i < pairs; i++ {
		var key string
		r, err := ecf.DecMode.UnmarshalFirst(rest, &key)
		if err != nil {
			return entity.Envelope{}
		}
		var val cbor.RawMessage
		r, err = ecf.DecMode.UnmarshalFirst(r, &val)
		if err != nil {
			return entity.Envelope{}
		}
		if key == "root" {
			var root struct {
				Type string          `cbor:"type"`
				Data cbor.RawMessage `cbor:"data"`
			}
			if ecf.Decode(val, &root) != nil {
				return entity.Envelope{}
			}
			return entity.Envelope{Root: entity.Entity{Type: root.Type, Data: root.Data}}
		}
		rest = r
	}
	return entity.Envelope{}
}

// BestEffortEnvelope recovers what it can from a frame that is well-formed but
// has been refused, so the refusal can be correlated (§4.11: "correlated by
// request_id where available"). It tries the full envelope decode; if that is
// defeated — a bad value in a typed field the refusal is ABOUT — it falls back
// to the root's type and raw data alone, which no value inside data can
// defeat. A request_id that is present must not be lost to a decoder the
// refused input can break.
func BestEffortEnvelope(data []byte) entity.Envelope {
	var env entity.Envelope
	if err := ecf.Decode(data, &env); err == nil {
		return env
	}
	var minimal struct {
		Root struct {
			Type string          `cbor:"type"`
			Data cbor.RawMessage `cbor:"data"`
		} `cbor:"root"`
	}
	if err := ecf.Decode(data, &minimal); err != nil {
		return entity.Envelope{}
	}
	return entity.Envelope{Root: entity.Entity{Type: minimal.Root.Type, Data: minimal.Root.Data}}
}
