package session

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// Transport message types (§4.0 Transport messages). Zero is never a type,
// which is what lets trailing zero padding be stripped.
const (
	TypeData  byte = 0x01
	TypeClose byte = 0x02
	TypeRekey byte = 0x03
)

const (
	// MaxCiphertext is the most a 2-byte length can declare, tag included.
	MaxCiphertext = 65535
	// MaxPlaintext is body ‖ type ‖ padding at most.
	MaxPlaintext = MaxCiphertext - tagLen // 65,519
	// minCiphertext is one type byte and the tag; shorter is malformed.
	minCiphertext = 1 + tagLen // 17

	// RekeyMessages bounds the messages one key protects, the REKEY that
	// retires it included (core rev 5): a sender sends REKEY no later than as
	// a key's 2^16-th message, and a receiver ends the session on a key's
	// 2^16 + 1-th.
	RekeyMessages = 1 << 16
	// RekeyAge bounds how long one key is used, from its first use. A sender
	// enforces it with a timer, idle or not (core rev 5: eager); a receiver
	// cannot measure the sender's time and does not enforce it.
	RekeyAge = 10 * time.Minute
)

// ErrMalformedTransport is a transport message that is malformed. Like a
// failed decryption it ends the session: the receiver closes the transport
// and sends nothing, because nothing it sent would answer authentically.
var ErrMalformedTransport = errors.New("session: malformed transport message")

// ErrClosed is a send or receive in a direction after its CLOSE.
var ErrClosed = errors.New("session: direction closed")

// Sender seals one direction's transport messages and enforces the signalled
// rekey: it emits REKEY (and calls Rekey()) itself before the current key
// would protect its 2^16-th message or be in use past rekeyAfter.
type Sender struct {
	cs *CipherState
	// Now is the clock the age bound reads; time.Now when nil.
	Now func() time.Time
	// rekeyAfter is when a key in use counts as due; < RekeyAge, so the REKEY
	// goes out before the 10-minute bound rather than at it.
	rekeyAfter time.Duration

	used     uint64    // messages the current key has protected
	firstUse time.Time // zero until the current key's first message
	closed   bool
}

// NewSender wraps the sending cipher state of a completed handshake.
func NewSender(cs *CipherState) *Sender {
	return &Sender{cs: cs, rekeyAfter: RekeyAge - time.Minute}
}

func (s *Sender) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Sender) rekeyDue() bool {
	if s.used >= RekeyMessages-1 { // only the REKEY itself may still use this key
		return true
	}
	return !s.firstUse.IsZero() && s.now().Sub(s.firstUse) >= s.rekeyAfter
}

// Seal returns the transport messages (each len ‖ ciphertext) that carry one
// message of type typ with body and pad zero bytes of padding. When a rekey
// is due it returns the REKEY first. CLOSE closes this direction: nothing
// may follow it.
func (s *Sender) Seal(typ byte, body []byte, pad int) ([][]byte, error) {
	if s.closed {
		return nil, ErrClosed
	}
	if typ != TypeData && typ != TypeClose {
		return nil, fmt.Errorf("%w: Seal of type 0x%02x (REKEY is the sender's own)", ErrMalformedTransport, typ)
	}
	var out [][]byte
	if s.rekeyDue() {
		t, err := s.Rekey()
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	t, err := s.seal(typ, body, pad)
	if err != nil {
		return nil, err
	}
	if typ == TypeClose {
		s.closed = true
	}
	return append(out, t), nil
}

// RekeyAt is when the current key must be retired by the sender's timer
// (core rev 5: eager rekey), and false when the key has protected no message —
// a key that protected nothing needs no REKEY. The session's writer arms a
// timer for it and calls Rekey when it fires, whether or not it has anything
// else to send. It is a minute inside RekeyAge, so a REKEY written late still
// lands within the bound.
func (s *Sender) RekeyAt() (time.Time, bool) {
	if s.closed || s.firstUse.IsZero() {
		return time.Time{}, false
	}
	return s.firstUse.Add(s.rekeyAfter), true
}

// Rekey sends REKEY under the current key and then calls Rekey() on it. A
// caller may force one; Seal does so itself when one is due, and the
// session's writer does so when RekeyAt passes.
func (s *Sender) Rekey() ([]byte, error) {
	if s.closed {
		return nil, ErrClosed
	}
	t, err := s.seal(TypeRekey, nil, 0)
	if err != nil {
		return nil, err
	}
	s.cs.Rekey()
	s.used = 0
	s.firstUse = time.Time{}
	return t, nil
}

func (s *Sender) seal(typ byte, body []byte, pad int) ([]byte, error) {
	if pad < 0 || len(body)+1+pad > MaxPlaintext {
		return nil, fmt.Errorf("%w: plaintext of %d bytes (max %d)", ErrMalformedTransport, len(body)+1+pad, MaxPlaintext)
	}
	pt := make([]byte, len(body)+1+pad)
	copy(pt, body)
	pt[len(body)] = typ
	ct, err := s.cs.EncryptWithAd(nil, pt)
	if err != nil {
		return nil, err
	}
	if s.firstUse.IsZero() {
		s.firstUse = s.now()
	}
	s.used++
	out := make([]byte, 2, 2+len(ct))
	binary.BigEndian.PutUint16(out, uint16(len(ct)))
	return append(out, ct...), nil
}

// Receiver opens one direction's transport messages.
type Receiver struct {
	cs     *CipherState
	closed bool
	used   uint64 // messages the current key has opened
}

// NewReceiver wraps the receiving cipher state of a completed handshake.
func NewReceiver(cs *CipherState) *Receiver { return &Receiver{cs: cs} }

// Open decrypts one ciphertext (without its 2-byte length) and returns its
// type and body. A REKEY is applied here — Rekey() after it decrypts — and is
// returned so the caller can see it; it carries no body. Any error ends the
// session.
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
	// Core rev 5: a key protects at most 2^16 messages, its REKEY included;
	// the receiver ends the session on the 2^16 + 1-th, because otherwise
	// nothing detects a sender that never rekeys.
	if r.used >= RekeyMessages {
		return 0, nil, fmt.Errorf("%w: a key's %d-th message (a key protects at most %d)", ErrMalformedTransport, r.used+1, RekeyMessages)
	}
	pt, err := r.cs.DecryptWithAd(nil, ciphertext)
	if err != nil {
		return 0, nil, err
	}
	r.used++
	end := len(pt)
	for end > 0 && pt[end-1] == 0 {
		end--
	}
	if end == 0 {
		return 0, nil, fmt.Errorf("%w: all-zero plaintext", ErrMalformedTransport)
	}
	typ, body = pt[end-1], pt[:end-1]
	switch typ {
	case TypeData:
	case TypeClose:
		if len(body) != 0 {
			return 0, nil, fmt.Errorf("%w: CLOSE with a body", ErrMalformedTransport)
		}
		r.closed = true
	case TypeRekey:
		if len(body) != 0 {
			return 0, nil, fmt.Errorf("%w: REKEY with a body", ErrMalformedTransport)
		}
		r.cs.Rekey()
		r.used = 0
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
