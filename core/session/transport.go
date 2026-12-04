package session

import (
	"errors"
	"fmt"
)

// Layer S — transport messages (§4.0 Transport messages): plaintext = type ‖
// body, the same over every binding. The binding (binding.go) protects and
// delimits each message; it never sees the type.
const (
	TypeData  byte = 0x01
	TypeClose byte = 0x02
)

// ErrMalformedTransport is a transport message that is malformed. Like a
// failed decryption it ends the session: the receiver closes the transport
// and sends nothing, because nothing it sent would answer authentically.
var ErrMalformedTransport = errors.New("session: malformed transport message")

// ErrClosed is a send or receive in a direction after its CLOSE.
var ErrClosed = errors.New("session: direction closed")

// Sender builds one direction's transport messages and hands each to the
// binding to protect. CLOSE closes the direction: nothing may follow it.
type Sender struct {
	p      Protector
	closed bool
}

// NewSender wraps the sending direction of an established channel.
func NewSender(p Protector) *Sender { return &Sender{p: p} }

// MaxBody is the largest DATA body one transport message carries on this
// binding: its largest plaintext, less the type byte.
func (s *Sender) MaxBody() int { return s.p.MaxPlaintext() - 1 }

// Seal returns the binding's wire form of one message of type typ with body.
func (s *Sender) Seal(typ byte, body []byte) ([]byte, error) {
	if s.closed {
		return nil, ErrClosed
	}
	if typ != TypeData && typ != TypeClose {
		return nil, fmt.Errorf("%w: Seal of type 0x%02x", ErrMalformedTransport, typ)
	}
	if 1+len(body) > s.p.MaxPlaintext() {
		return nil, fmt.Errorf("%w: plaintext of %d bytes (max %d)", ErrMalformedTransport, 1+len(body), s.p.MaxPlaintext())
	}
	pt := make([]byte, 1+len(body))
	pt[0] = typ
	copy(pt[1:], body)
	t, err := s.p.Protect(pt)
	if err != nil {
		return nil, err
	}
	if typ == TypeClose {
		s.closed = true
	}
	return t, nil
}

// Receiver opens one direction's transport messages.
type Receiver struct {
	u      Unprotector
	closed bool
}

// NewReceiver wraps the receiving direction of an established channel.
func NewReceiver(u Unprotector) *Receiver { return &Receiver{u: u} }

// Open unprotects one message, as delimited by the binding, and returns its
// type and body. Any error ends the session: a failed unprotect, an empty
// plaintext, an unknown type, a CLOSE with a body, anything after CLOSE.
func (r *Receiver) Open(msg []byte) (typ byte, body []byte, err error) {
	if r.closed {
		return 0, nil, fmt.Errorf("%w: a message after CLOSE", ErrMalformedTransport)
	}
	pt, err := r.u.Unprotect(msg)
	if err != nil {
		return 0, nil, err
	}
	if len(pt) == 0 {
		return 0, nil, fmt.Errorf("%w: no type byte", ErrMalformedTransport)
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
