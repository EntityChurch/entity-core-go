package wire

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/hash"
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
//  3. THEN THE CLOSED WRAPPER → ErrEnvelopeDecode (400 invalid_request, no
//     request). The envelope map holds root and, with entries, included;
//     each entity map in it holds type, data and content_hash; nothing else
//     (carried-request DRAFT 7 §3.1, F121). The struct decode drops an
//     unknown key, so without this two envelopes share one name.
//  4. THEN the struct decode. A failure here on well-formed canonical bytes is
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
		return wellformedPrefixRoot(data), fmt.Errorf("decode envelope: %w: %w: %w", ecerrors.ErrEnvelopeDecode, ErrNotWellFormed, werr)
	}
	if cerr := ecf.RequireCanonical(data); cerr != nil {
		return BestEffortEnvelope(data), cerr
	}
	if werr := closedWrapper(data); werr != nil {
		return BestEffortEnvelope(data), fmt.Errorf("decode envelope: %w: %w", ecerrors.ErrEnvelopeDecode, werr)
	}
	if cerr := causeMajor(data); cerr != nil {
		return BestEffortEnvelope(data), fmt.Errorf("decode envelope: %w: %w", ecerrors.ErrEnvelopeDecode, cerr)
	}
	var env entity.Envelope
	if err := ecf.Decode(data, &env); err != nil {
		// §4.11 (0.8.2.25): a whole frame that will not decode is the
		// "never becomes an Envelope" population — tag it so the serve loop
		// answers 400 invalid_request rather than bare-closing, and so it can
		// keep the (synchronized) connection alive for admitted in-flight work.
		return BestEffortEnvelope(data), fmt.Errorf("decode envelope: %w: %w", ecerrors.ErrEnvelopeDecode, err)
	}
	return env, nil
}

// ExceedsNestingBound reports that a frame was refused for its nesting depth
// (§4.10(d), ecf.MaxNestedLevels). Before establishment that refusal ends the
// session with no byte whatever the frame (-41-B G1, DRAFT 6): it is judged
// before the frame's uri and operation can be read.
func ExceedsNestingBound(err error) bool {
	var e *cbor.MaxNestedLevelError
	return errors.As(err, &e)
}

// ErrNotWellFormed marks a frame that does not decode as CBOR at all. It is
// the line §3.3 draws for a response (0.8.3.27): a frame that decodes as
// CBOR, whose root is an EXECUTE_RESPONSE, and that fails the boundary is
// discarded, never answered; anything that does not decode that far keeps
// §4.11's refusal. The root a not-well-formed frame returns is a prefix read
// for correlation only, so its type does not make the frame a response.
var ErrNotWellFormed = errors.New("frame is not well-formed CBOR")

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

// The wrapper's keys, as their canonical encodings: a key is matched on its
// bytes, so a byte-string or integer key spelling "root" is not "root".
var (
	keyRoot        = []byte("\x64root")
	keyIncluded    = []byte("\x68included")
	keyType        = []byte("\x64type")
	keyData        = []byte("\x64data")
	keyContentHash = []byte("\x6ccontent_hash")
)

// closedWrapper is carried-request DRAFT 7's closed wire wrapper (§3.1; F121,
// and arch's included-empty ruling). The envelope map holds root and, only
// when it has entries, included, and nothing else; each entity map directly
// in it holds type, data and content_hash, and nothing else. A missing key is
// not this check's business: put step 1's entity test refuses it after the
// struct decode. Fields inside data stay open (§2.10) — data is hashed, the
// wrapper is not.
//
// It runs on bytes already known canonical, so a definite length and no
// duplicate key are given. A head this walk cannot read is refused too, never
// passed: a check that cannot see a frame must not wave it through.
func closedWrapper(data []byte) error {
	pairs, err := mapPairs(data)
	if err != nil {
		return fmt.Errorf("envelope: %w", err)
	}
	for _, kv := range pairs {
		switch {
		case bytes.Equal(kv[0], keyRoot):
			if err := closedEntity(kv[1]); err != nil {
				return fmt.Errorf("root: %w", err)
			}
		case bytes.Equal(kv[0], keyIncluded):
			entries, err := mapPairs(kv[1])
			if err != nil {
				return fmt.Errorf("included: %w", err)
			}
			if len(entries) == 0 {
				return fmt.Errorf("included is present with no entries: write {root} (DRAFT 7 §3.1)")
			}
			for _, e := range entries {
				if err := closedEntity(e[1]); err != nil {
					return fmt.Errorf("an included entity: %w", err)
				}
			}
		default:
			return fmt.Errorf("the envelope map has a key other than root and included (DRAFT 7 §3.1, F121)")
		}
	}
	return nil
}

// causeMajor runs the receive boundary's next two causes each over the whole
// envelope before the next, so a frame failing two answers one code at every
// peer (amendment PROPOSAL-POST-0.8.3.28 D-4, leaning (a); the 0.8.3.10
// precedent): first the entity test — every root and included value is a map
// with a text type, data, and a content_hash that decodes as a system/hash,
// and every included key decodes as one (invalid_request) — then the format
// of every content_hash and every key (unsupported_content_hash_format). The
// bindings, root then included, follow in ValidateAll and share one code, so
// their order among entries cannot change an answer. Until 2026-10-17 go
// judged formats inside the struct decode and entities in Go's randomised map
// order, and one two-cause frame drew either code.
func causeMajor(data []byte) error {
	pairs, err := mapPairs(data)
	if err != nil {
		return fmt.Errorf("envelope: %w", err)
	}
	var ents, keys [][]byte
	for _, kv := range pairs {
		switch {
		case bytes.Equal(kv[0], keyRoot):
			ents = append(ents, kv[1])
		case bytes.Equal(kv[0], keyIncluded):
			entries, err := mapPairs(kv[1])
			if err != nil {
				return fmt.Errorf("included: %w", err)
			}
			for _, e := range entries {
				keys = append(keys, e[0])
				ents = append(ents, e[1])
			}
		}
	}
	var hashes [][]byte
	for _, raw := range ents {
		ch, err := entityTest(raw)
		if err != nil {
			return err
		}
		hashes = append(hashes, ch)
	}
	for _, raw := range keys {
		var b []byte
		if ecf.Decode(raw, &b) != nil {
			return fmt.Errorf("%w: an included key is not a byte string", ecerrors.ErrInvalidEntity)
		}
		hashes = append(hashes, b)
	}
	var formatErr error
	for _, b := range hashes {
		if _, err := hash.FromBytes(b); err != nil {
			if !errors.Is(err, ecerrors.ErrUnknownAlgorithm) {
				return fmt.Errorf("%w: a hash does not decode as a system/hash: %w", ecerrors.ErrInvalidEntity, err)
			}
			if formatErr == nil {
				formatErr = err
			}
		}
	}
	return formatErr
}

// entityTest is §6.3 put step 1's test on one raw entity: a map with a
// non-empty text type, data, and a content_hash that is a non-empty byte
// string. It returns the content_hash's bytes.
func entityTest(raw []byte) ([]byte, error) {
	if len(raw) == 0 || raw[0]>>5 != 5 {
		return nil, fmt.Errorf("%w: a root or included value is not a map", ecerrors.ErrInvalidEntity)
	}
	pairs, err := mapPairs(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ecerrors.ErrInvalidEntity, err)
	}
	var typ string
	var ch []byte
	sawType, sawData, sawHash := false, false, false
	for _, kv := range pairs {
		switch {
		case bytes.Equal(kv[0], keyType):
			sawType = ecf.Decode(kv[1], &typ) == nil && typ != ""
		case bytes.Equal(kv[0], keyData):
			sawData = len(kv[1]) > 0
		case bytes.Equal(kv[0], keyContentHash):
			sawHash = ecf.Decode(kv[1], &ch) == nil && len(ch) > 0
		}
	}
	if !sawType || !sawData || !sawHash {
		return nil, fmt.Errorf("%w: an entity has no text type, no data, or no content_hash (§6.3 put step 1)", ecerrors.ErrInvalidEntity)
	}
	return ch, nil
}

// closedEntity refuses a key in an entity map other than type, data and
// content_hash. A value that is not a map is left to the struct decode.
func closedEntity(raw []byte) error {
	if len(raw) == 0 || raw[0]>>5 != 5 {
		return nil
	}
	pairs, err := mapPairs(raw)
	if err != nil {
		return err
	}
	for _, kv := range pairs {
		if !bytes.Equal(kv[0], keyType) && !bytes.Equal(kv[0], keyData) && !bytes.Equal(kv[0], keyContentHash) {
			return fmt.Errorf("an entity map has a key other than type, data and content_hash (DRAFT 7 §3.1, F121)")
		}
	}
	return nil
}

// mapPairs splits one definite-length CBOR map into its raw key and value
// items. Anything else — another major type, an indefinite length, a short
// item, bytes left after the map — is an error.
func mapPairs(b []byte) ([][2]cbor.RawMessage, error) {
	if len(b) == 0 || b[0]>>5 != 5 {
		return nil, fmt.Errorf("not a map")
	}
	n, rest, err := mapLen(b)
	if err != nil {
		return nil, err
	}
	if n > uint64(len(rest)) {
		return nil, fmt.Errorf("map head claims %d pairs in %d bytes", n, len(rest))
	}
	pairs := make([][2]cbor.RawMessage, 0, n)
	for i := uint64(0); i < n; i++ {
		var k, v cbor.RawMessage
		if rest, err = ecf.DecMode.UnmarshalFirst(rest, &k); err != nil {
			return nil, err
		}
		if rest, err = ecf.DecMode.UnmarshalFirst(rest, &v); err != nil {
			return nil, err
		}
		pairs = append(pairs, [2]cbor.RawMessage{k, v})
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("%d bytes after the map", len(rest))
	}
	return pairs, nil
}

// mapLen reads a map head's pair count and returns the bytes after the head.
func mapLen(b []byte) (uint64, []byte, error) {
	ai := b[0] & 0x1f
	switch {
	case ai < 24:
		return uint64(ai), b[1:], nil
	case ai <= 27:
		w := 1 << (ai - 24)
		if len(b) < 1+w {
			return 0, nil, fmt.Errorf("truncated map head")
		}
		var n uint64
		for _, c := range b[1 : 1+w] {
			n = n<<8 | uint64(c)
		}
		return n, b[1+w:], nil
	default:
		return 0, nil, fmt.Errorf("map head with additional information %d", ai)
	}
}
