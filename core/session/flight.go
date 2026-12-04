package session

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// The session layer's first four bytes: "ECS" and the layer's version. The
// version is never negotiated; a peer that receives one it does not implement
// closes with no byte (§4.0 Agility).
var offerPrefix = [4]byte{'E', 'C', 'S', 0x01}

const (
	maxSuites     = 16
	maxNameLen    = 64
	maxRetryIndex = 0x0F

	// Flight 2's first byte.
	flight2Continue byte = 0x00
	flight2Refuse   byte = 0xFF
)

var (
	// ErrMalformedFlight is a flight 1 (or flight element) that is not
	// well-formed. It is closed with no byte: 0xFF means only "a well-formed
	// offer I cannot meet".
	ErrMalformedFlight = errors.New("session: malformed flight")
	// ErrNoCommonSuite is the responder's 0xFF.
	ErrNoCommonSuite = errors.New("session: no offered suite is supported")
	// ErrBadRetry is a retry the initiator must abort on: a second retry, or a
	// k it did not offer.
	ErrBadRetry = errors.New("session: retry refused")
)

// EncodeOffer builds "ECS" 0x01 ‖ n ‖ n × (len ‖ name) in the caller's
// preference order. It refuses what a responder would close on.
func EncodeOffer(names []string) ([]byte, error) {
	if err := validateNames(names); err != nil {
		return nil, err
	}
	out := append([]byte(nil), offerPrefix[:]...)
	out = append(out, byte(len(names)))
	for _, n := range names {
		out = append(out, byte(len(n)))
		out = append(out, n...)
	}
	return out, nil
}

func validateNames(names []string) error {
	if len(names) < 1 || len(names) > maxSuites {
		return fmt.Errorf("%w: %d suites (1–16)", ErrMalformedFlight, len(names))
	}
	seen := make(map[string]bool, len(names))
	for _, n := range names {
		if len(n) < 1 || len(n) > maxNameLen {
			return fmt.Errorf("%w: suite name of length %d (1–64)", ErrMalformedFlight, len(n))
		}
		for i := 0; i < len(n); i++ {
			if n[i] < 0x21 || n[i] > 0x7E { // rev 5: no space, so no reader trims one
				return fmt.Errorf("%w: non-printable byte 0x%02x in a suite name", ErrMalformedFlight, n[i])
			}
		}
		if seen[n] {
			return fmt.Errorf("%w: duplicate suite name %q", ErrMalformedFlight, n)
		}
		seen[n] = true
	}
	return nil
}

// Flight1 is a parsed initiator flight 1.
type Flight1 struct {
	// Offer is the offer exactly as received, prefix included: it is the
	// prologue's input.
	Offer []byte
	// Suites is the initiator's preference order.
	Suites []string
	// M1 is the Noise handshake message, without its length prefix.
	M1 []byte
}

// ReadFlight1 reads offer ‖ len16(M1) ‖ M1 from r. Every malformed case — a
// wrong prefix or version, n outside 1–16, a name of length 0 or over 64, a
// name with a byte outside 0x21–0x7E or a duplicate, a truncated offer, or,
// under an offer[0] the responder supports, an M1 whose declared length is not
// 1,216 — is ErrMalformedFlight, and the caller closes with no byte. Under an
// offer[0] it does not support, M1 is skipped by its len16 (core rev 5) and
// Flight1.M1 is nil: the responder answers a retry or 0xFF. It reads no byte
// past a refused length, so it buffers nothing it would refuse.
func ReadFlight1(r io.Reader, supported func(string) bool) (*Flight1, error) {
	var head [5]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, fmt.Errorf("%w: truncated offer: %v", ErrMalformedFlight, err)
	}
	if [4]byte(head[:4]) != offerPrefix {
		return nil, fmt.Errorf("%w: prefix %x", ErrMalformedFlight, head[:4])
	}
	n := int(head[4])
	if n < 1 || n > maxSuites {
		return nil, fmt.Errorf("%w: %d suites (1–16)", ErrMalformedFlight, n)
	}
	offer := append([]byte(nil), head[:]...)
	names := make([]string, 0, n)
	for range n {
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return nil, fmt.Errorf("%w: truncated offer: %v", ErrMalformedFlight, err)
		}
		if l[0] < 1 || l[0] > maxNameLen {
			return nil, fmt.Errorf("%w: suite name of length %d (1–64)", ErrMalformedFlight, l[0])
		}
		name := make([]byte, l[0])
		if _, err := io.ReadFull(r, name); err != nil {
			return nil, fmt.Errorf("%w: truncated offer: %v", ErrMalformedFlight, err)
		}
		offer = append(offer, l[0])
		offer = append(offer, name...)
		names = append(names, string(name))
	}
	if err := validateNames(names); err != nil {
		return nil, err
	}
	if !supported(names[0]) {
		if err := skipMessage(r); err != nil {
			return nil, err
		}
		return &Flight1{Offer: offer, Suites: names}, nil
	}
	m1, err := readMessage(r, M1Len)
	if err != nil {
		return nil, err
	}
	return &Flight1{Offer: offer, Suites: names, M1: m1}, nil
}

// readMessage reads Mx = 2-byte big-endian length ‖ that many bytes, and
// refuses any declared length but want before reading the body.
func readMessage(r io.Reader, want int) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, fmt.Errorf("%w: truncated message length: %v", ErrMalformedFlight, err)
	}
	if got := int(binary.BigEndian.Uint16(l[:])); got != want {
		return nil, fmt.Errorf("%w: message declares %d bytes, want %d", ErrMalformedFlight, got, want)
	}
	m := make([]byte, want)
	if _, err := io.ReadFull(r, m); err != nil {
		return nil, fmt.Errorf("%w: truncated message: %v", ErrMalformedFlight, err)
	}
	return m, nil
}

// skipMessage discards len16 ‖ that many bytes: an M1 under a suite this
// responder does not run, whose length it therefore cannot check.
func skipMessage(r io.Reader) error {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return fmt.Errorf("%w: truncated message length: %v", ErrMalformedFlight, err)
	}
	if _, err := io.CopyN(io.Discard, r, int64(binary.BigEndian.Uint16(l[:]))); err != nil {
		return fmt.Errorf("%w: truncated message: %v", ErrMalformedFlight, err)
	}
	return nil
}

// Supported reports whether this build runs suite name: today the one suite
// every peer MUST offer and support.
func Supported(name string) bool { return name == SuiteName }

// EncodeMessage prefixes a handshake message with its 2-byte length.
func EncodeMessage(m []byte) []byte {
	out := make([]byte, 2, 2+len(m))
	binary.BigEndian.PutUint16(out, uint16(len(m)))
	return append(out, m...)
}

// EncodeFlight1 is offer ‖ len ‖ M1.
func EncodeFlight1(offer, m1 []byte) []byte {
	return append(append([]byte(nil), offer...), EncodeMessage(m1)...)
}

// SelectSuite is the responder's choice: the index of the FIRST suite in the
// initiator's order that it supports, or −1 (answer 0xFF). The responder's own
// preference plays no part, so a forged retry has nothing to choose between.
func SelectSuite(offered []string, supported func(string) bool) int {
	for i, s := range offered {
		if supported(s) {
			return i
		}
	}
	return -1
}

// Flight2Answer is the responder's first byte for a selection index: 0x00 to
// continue under offer[0] (followed by M2), k (0x01–0x0F) for a retry under
// offer[k], 0xFF when nothing is supported.
func Flight2Answer(index int) byte {
	switch {
	case index < 0:
		return flight2Refuse
	case index == 0:
		return flight2Continue
	default:
		return byte(index)
	}
}

// Flight2 is what the initiator read as the responder's flight 2.
type Flight2 struct {
	// Retry is k > 0 when the responder asked for a restart under offer[k];
	// M2 is then nil.
	Retry int
	// M2 is the Noise handshake message (Retry == 0).
	M2 []byte
}

// ReadFlight2 reads the responder's answer. offered is how many suites the
// initiator offered, and retried whether this offer already followed a retry.
// It aborts on a second retry, a k it did not offer, any other byte, and an M2
// of any length but 1,152. 0xFF is ErrNoCommonSuite: the initiator MUST NOT
// narrow or reorder its offer because of it.
func ReadFlight2(r io.Reader, offered int, retried bool) (*Flight2, error) {
	var b [1]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return nil, fmt.Errorf("%w: no flight 2: %v", ErrHandshake, err)
	}
	switch k := b[0]; {
	case k == flight2Continue:
		m2, err := readMessage(r, M2Len)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrHandshake, err)
		}
		return &Flight2{M2: m2}, nil
	case k == flight2Refuse:
		return nil, ErrNoCommonSuite
	case k >= 0x01 && k <= maxRetryIndex:
		if retried {
			return nil, fmt.Errorf("%w: a second retry", ErrBadRetry)
		}
		if int(k) >= offered {
			return nil, fmt.Errorf("%w: k=%d, %d offered", ErrBadRetry, k, offered)
		}
		return &Flight2{Retry: int(k)}, nil
	default:
		return nil, fmt.Errorf("%w: flight 2 byte 0x%02x", ErrHandshake, k)
	}
}
