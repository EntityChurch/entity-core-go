package ecf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"unicode/utf8"

	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
)

// RequireCanonical walks a CBOR-encoded value (an ECF frame or any nested ECF
// item) and returns ErrNonCanonicalECF if ANY item is not in canonical ECF form.
// It is the full-canonical successor to ForbidTags: where ForbidTags refused only
// CBOR tags (and indefinite lengths), this refuses every non-canonical encoding
// the spec has required refusing since 0.8.2.27 (ENTITY-CBOR-ENCODING §1.11, §9.2,
// §6.3; ENTITY-CORE-PROTOCOL §4.11 — 0.8.3.23):
//
//   - a CBOR tag (major 6, including tag 55799) at ANY position — envelope, entity
//     wrapper, or data field, any depth (§6.3; 0.8.3.23 extended the scope from
//     "a data-field position" to the whole frame);
//   - an indefinite-length item;
//   - a non-minimal integer / length argument (a wider encoding than needed);
//   - map keys out of §1.3 (RFC 8949 §4.2.1 core-deterministic) order;
//   - a duplicate map key;
//   - a non-shortest float (a float wider than its shortest lossless form);
//   - invalid UTF-8 in a text string, undefined, or an unassigned simple value
//     (0.8.3.24 P-6: the line is RFC 8949 well-formedness — these are
//     well-formed and not ECF).
//
// IT IS A CANONICITY CHECK, NOT A WELL-FORMEDNESS CHECK. The caller MUST run it
// only on bytes ecf.Decode has already accepted as well-formed CBOR, so that a
// malformed frame is the §4.11 "undecodable" arm (400 invalid_request), not this
// one (400 non_canonical_ecf). On a structural surprise — a truncation, a
// reserved additional-info value, or a two-byte simple value below 32, each of
// which a well-formed decode rejects — the walk DEFERS (returns nil), leaving fxamacker as the single
// authority on well-formedness so the two can never disagree and reject a frame
// go's own encoder produced.
func RequireCanonical(data []byte) error {
	if _, err := scanCanonical(data, 0, 0); err != nil {
		return err
	}
	return nil
}

// maxScanDepth bounds scanCanonical's recursion. It is set ABOVE the decoder's
// MaxNestedLevels so that every frame ecf.Decode will ACCEPT is scanned to full
// depth (no canonicity hole below the decoder's own cap), while a frame nested
// deeper — which Decode rejects as MALFORMED (400 invalid_request), not as
// non-canonical — is DEFERRED here rather than recursed into. Without this bound
// a ~16 MiB frame of nested 1-element arrays (wire.MaxFrameSize) drives ~16M
// stack frames and crashes the process: a remote, pre-auth stack-overflow DoS
// introduced by 0.8.3.23 moving RequireCanonical onto the RAW receive bytes
// BEFORE Decode (so the decoder's own nesting cap does not protect the scan).
// entity-core-py measured the same shape at its seat (ROUTING-2026-10-02-a §4.1).
// The small margin over MaxNestedLevels absorbs any off-by-one between the two
// depth counts, so the scan can never defer on a structure the decoder accepts.
const maxScanDepth = MaxNestedLevels + 4

// scanCanonical scans one CBOR item at off and returns the offset past it. It
// errors (ErrNonCanonicalECF) on the first non-canonical feature; it returns
// (off, nil) deferral on a structural surprise (see RequireCanonical).
func scanCanonical(data []byte, off, depth int) (int, error) {
	if off >= len(data) {
		return len(data), nil // structural: defer
	}
	if depth > maxScanDepth {
		// Over-deep: deeper than any frame Decode will accept, so it is a
		// malformedness (→ 400 invalid_request at Decode), not a canonicity
		// fault. Defer rather than recurse — the recursion is the DoS.
		return len(data), nil
	}
	itemStart := off
	ib := data[off]
	major := ib >> 5
	ai := ib & 0x1f
	off++

	var arg uint64
	switch {
	case ai < 24:
		arg = uint64(ai)
	case ai == 24:
		if off+1 > len(data) {
			return len(data), nil
		}
		arg = uint64(data[off])
		off++
		if major == 7 {
			// A two-byte simple value below 32 is NOT WELL-FORMED (RFC 8949
			// §3.3), so it is the decoder's to refuse, 400 invalid_request
			// (0.8.3.24 P-6, ECF §9.2). Defer. It was refused here as
			// non_canonical_ecf until 0.8.3.24. A value >= 32 is well-formed and
			// unassigned, and is refused below with the other simple values.
			if arg < 32 {
				return len(data), nil
			}
		} else if arg < 24 {
			return 0, nonCanon("non-minimal integer/length: value %d encoded in 1 extra byte", arg)
		}
	case ai == 25:
		if off+2 > len(data) {
			return len(data), nil
		}
		arg = uint64(binary.BigEndian.Uint16(data[off:]))
		off += 2
		if major != 7 && arg <= 0xFF {
			return 0, nonCanon("non-minimal integer/length: value %d encoded in 2 bytes", arg)
		}
	case ai == 26:
		if off+4 > len(data) {
			return len(data), nil
		}
		arg = uint64(binary.BigEndian.Uint32(data[off:]))
		off += 4
		if major != 7 && arg <= 0xFFFF {
			return 0, nonCanon("non-minimal integer/length: value %d encoded in 4 bytes", arg)
		}
	case ai == 27:
		if off+8 > len(data) {
			return len(data), nil
		}
		arg = binary.BigEndian.Uint64(data[off:])
		off += 8
		if major != 7 && arg <= 0xFFFFFFFF {
			return 0, nonCanon("non-minimal integer/length: value %d encoded in 8 bytes", arg)
		}
	case ai == 31:
		return 0, nonCanon("indefinite-length item (major %d)", major)
	default: // 28, 29, 30 — reserved additional info: a malformedness, defer.
		return len(data), nil
	}

	switch major {
	case 0, 1: // unsigned / negative int
		return off, nil
	case 2, 3: // byte / text string
		end := off + int(arg)
		if end > len(data) || end < off {
			return len(data), nil // structural: defer
		}
		// Invalid UTF-8 in a text string is well-formed CBOR that is not ECF:
		// 400 non_canonical_ecf (0.8.3.24 P-6). The decoder also refuses it, as
		// a malformedness, so without this check go answered invalid_request.
		// The length is fixed by the head, so a truncation was deferred above
		// and never reaches the UTF-8 test.
		if major == 3 && !utf8.Valid(data[off:end]) {
			return 0, nonCanon("invalid UTF-8 in a text string at depth %d", depth)
		}
		return end, nil
	case 4: // array
		for i := uint64(0); i < arg; i++ {
			var err error
			if off, err = scanCanonical(data, off, depth+1); err != nil {
				return 0, err
			}
		}
		return off, nil
	case 5: // map — keys must be in §1.3 order and unique
		var prevKey []byte
		for i := uint64(0); i < arg; i++ {
			keyStart := off
			var err error
			if off, err = scanCanonical(data, off, depth+1); err != nil { // key
				return 0, err
			}
			key := data[keyStart:off]
			if prevKey != nil {
				switch cmp := bytes.Compare(prevKey, key); {
				case cmp > 0:
					return 0, nonCanon("map keys out of canonical order at depth %d (§1.3 core-deterministic)", depth)
				case cmp == 0:
					return 0, nonCanon("duplicate map key at depth %d", depth)
				}
			}
			prevKey = key
			if off, err = scanCanonical(data, off, depth+1); err != nil { // value
				return 0, err
			}
		}
		return off, nil
	case 6: // TAG — forbidden at any position (§6.3; 0.8.3.23).
		return 0, nonCanon("CBOR tag %d (major type 6) at depth %d — tags are forbidden in ECF at any position (ENTITY-CBOR-ENCODING §6.3; 0.8.3.23)", arg, depth)
	case 7: // simple value / float
		if ai == 25 || ai == 26 || ai == 27 {
			if !isShortestFloat(data[itemStart:off]) {
				return 0, nonCanon("non-shortest float encoding at depth %d", depth)
			}
			return off, nil
		}
		// ECF's simple values are false (20), true (21) and null (22). undefined
		// (23) is not an ECF value — no ECF type maps to it, and whether a decoder
		// admits it is a property of its in-memory model — and every other simple
		// value is unassigned: all are 400 non_canonical_ecf (0.8.3.24 P-6, ECF
		// §3.5/§9.2). go admitted undefined until 0.8.3.24.
		if arg != 20 && arg != 21 && arg != 22 {
			return 0, nonCanon("simple value %d at depth %d is not an ECF value (false, true and null are; undefined and unassigned values are not)", arg, depth)
		}
		return off, nil
	default:
		return len(data), nil
	}
}

// isShortestFloat reports whether a single CBOR float item is already in its
// shortest lossless form (ShortestFloat16, as CoreDetEncOptions encodes). It
// re-encodes the decoded value through the SAME canonical encoder and compares
// bytes — so the test is identical to what go's own writer produces and cannot
// false-positive on a frame go emitted. On any decode/encode surprise it returns
// true (defer), leaving fxamacker the authority.
func isShortestFloat(item []byte) bool {
	var v interface{}
	if err := Decode(item, &v); err != nil {
		return true
	}
	canonical, err := Encode(v)
	if err != nil {
		return true
	}
	return bytes.Equal(item, canonical)
}

func nonCanon(format string, a ...interface{}) error {
	return fmt.Errorf("%w: "+format, append([]interface{}{ecerrors.ErrNonCanonicalECF}, a...)...)
}
