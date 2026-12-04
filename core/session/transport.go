package session

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Transport message types (§4.0 Transport messages): plaintext = type ‖ body.
const (
	TypeData  byte = 0x01
	TypeClose byte = 0x02
)

const (
	// MaxCiphertext is the most a 2-byte length can declare, tag included.
	MaxCiphertext = 65535
	// MaxPlaintext is type ‖ body at most.
	MaxPlaintext = MaxCiphertext - tagLen // 65,519
	// minCiphertext is one type byte and the tag; shorter is malformed.
	minCiphertext = 1 + tagLen // 17
)

// ErrMalformedTransport is a transport message that is malformed. Like a
// failed decryption it ends the session: the receiver closes the transport
// and sends nothing, because nothing it sent would answer authentically.
var ErrMalformedTransport = errors.New("session: malformed transport message")

// ErrClosed is a send or receive in a direction after its CLOSE.
var ErrClosed = errors.New("session: direction closed")

// Sender seals one direction's transport messages. The nonce is the count of
// messages in that direction from zero; the cipher state refuses to reach
// 2^64 − 1 (ErrNonceExhausted), and the session closes before it.
type Sender struct {
	cs     *CipherState
	closed bool
}

// NewSender wraps the sending cipher state of a completed handshake.
func NewSender(cs *CipherState) *Sender { return &Sender{cs: cs} }

// Seal returns the transport message T = len16 ‖ ciphertext carrying one
// message of type typ with body. CLOSE closes this direction: nothing may
// follow it.
func (s *Sender) Seal(typ byte, body []byte) ([]byte, error) {
	if s.closed {
		return nil, ErrClosed
	}
	if typ != TypeData && typ != TypeClose {
		return nil, fmt.Errorf("%w: Seal of type 0x%02x", ErrMalformedTransport, typ)
	}
	if 1+len(body) > MaxPlaintext {
		return nil, fmt.Errorf("%w: plaintext of %d bytes (max %d)", ErrMalformedTransport, 1+len(body), MaxPlaintext)
	}
	pt := make([]byte, 1+len(body))
	pt[0] = typ
	copy(pt[1:], body)
	ct, err := s.cs.EncryptWithAd(nil, pt)
	if err != nil {
		return nil, err
	}
	if typ == TypeClose {
		s.closed = true
	}
	out := make([]byte, 2, 2+len(ct))
	binary.BigEndian.PutUint16(out, uint16(len(ct)))
	return append(out, ct...), nil
}

// Receiver opens one direction's transport messages.
type Receiver struct {
	cs     *CipherState
	closed bool
}

// NewReceiver wraps the receiving cipher state of a completed handshake.
func NewReceiver(cs *CipherState) *Receiver { return &Receiver{cs: cs} }

// Open decrypts one ciphertext (without its 2-byte length) and returns its
// type and body. Any error ends the session: a failed decryption, an unknown
// type, a CLOSE with a body, anything after CLOSE.
func (r *Receiver) Open(ciphertext []byte) (typ byte, body []byte, err error) {
	if r.closed {
		return 0, nil, fmt.Errorf("%w: a message after CLOSE", ErrMalformedTransport)
	}
	if len(ciphertext) < minCiphertext {
		return 0, nil, fmt.Errorf("%w: ciphertext of %d bytes (min %d)", ErrMalformedTransport, len(ciphertext), minCiphertext)
	}
	if len(ciphertext) > MaxCiphertext {
		return 0, nil, fmt.Errorf("%w: ciphertext of %d bytes (max %d)", ErrMalformedTransport, len(ciphertext), MaxCiphertext)
	}
	pt, err := r.cs.DecryptWithAd(nil, ciphertext)
	if err != nil {
		return 0, nil, err
	}
	typ, body = pt[0], pt[1:]
	switch typ {
	case TypeData:
	case TypeClose:
		if len(body) != 0 {
			return 0, nil, fmt.Errorf("%w: CLOSE with a body", ErrMalformedTransport)
		}
		r.closed = true
	default:
		return 0, nil, fmt.Errorf("%w: unknown type 0x%02x", ErrMalformedTransport, typ)
	}
	return typ, body, nil
}

// Closed reports whether the peer's CLOSE has been received.
func (r *Receiver) Closed() bool { return r.closed }

// SplitTransport splits one T = len ‖ ciphertext off the front of b. It
// returns ok=false when b holds less than a whole message.
func SplitTransport(b []byte) (ciphertext, rest []byte, ok bool) {
	if len(b) < 2 {
		return nil, b, false
	}
	n := int(binary.BigEndian.Uint16(b))
	if len(b) < 2+n {
		return nil, b, false
	}
	return b[2 : 2+n], b[2+n:], true
}
