package session

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
)

// ChannelPlain is the plain binding's registered name (channel DRAFT 3 §4.4):
// the session with no channel protection. It provides C-0 and C-5 and none of
// C-1 to C-4, so it is not a secure binding.
const ChannelPlain = "plain"

// The plain binding's bytes (§4.4):
//
//	initiator:  "ECP" 0x01 ‖ r_i
//	responder:  0x00 ‖ r_r       (a responder that does not accept plain closes with no byte)
//	binding value = SHA-256("entity-core-plain/1" ‖ r_i ‖ r_r)
//	then:       T = len16 ‖ type ‖ body, 1 ≤ len ≤ 65,535
const (
	// PlainMaxPlaintext is type ‖ body at most: the largest DATA body is
	// 65,534 bytes.
	PlainMaxPlaintext = 65535
	plainRandomLen    = 32
	plainAccept       = 0x00
)

var (
	plainPrefix = [4]byte{'E', 'C', 'P', 0x01}
	plainLabel  = []byte("entity-core-plain/1")

	// ErrPlainRefused is a plain dial the responder closed with no byte: it
	// does not accept plain (§4.4 rule 3), or it is not a plain responder.
	ErrPlainRefused = errors.New("session: the responder does not accept plain")
	// ErrUnknownChannel is a first flight that opens no binding this listener
	// serves. It is closed with no byte.
	ErrUnknownChannel = errors.New("session: the first bytes open no binding this responder serves")
)

// PlainBindingValue is §4.4's binding value: C-0, fresh from both ends, and
// not exclusive (C-3), so a party on the path who relays both halves unchanged
// gains a seat and no identity.
func PlainBindingValue(ri, rr []byte) [32]byte {
	h := sha256.New()
	h.Write(plainLabel)
	h.Write(ri)
	h.Write(rr)
	return [32]byte(h.Sum(nil))
}

// PlainClient runs the plain initiator over raw and returns the established
// session. A dialer calls it only for an address that names plain (§4.4 rule
// 1), and never after an ecs or tls13 dial failed (rule 2). A responder that
// closes with no byte is ErrPlainRefused; raw is closed.
func PlainClient(raw net.Conn) (*Conn, error) {
	ch, err := PlainInitiate(raw)
	if err != nil {
		return nil, err
	}
	return NewConn(raw, ch), nil
}

// PlainInitiate is PlainClient's exchange alone: it returns the established
// channel for a caller that runs layer S itself.
func PlainInitiate(raw net.Conn) (Channel, error) {
	ri := make([]byte, plainRandomLen)
	if _, err := rand.Read(ri); err != nil {
		return Channel{}, err
	}
	if _, err := raw.Write(append(plainPrefix[:], ri...)); err != nil {
		raw.Close()
		return Channel{}, fmt.Errorf("session: write plain open: %w", err)
	}
	var answer [1 + plainRandomLen]byte
	if n, err := io.ReadFull(raw, answer[:]); err != nil {
		raw.Close()
		if n == 0 {
			return Channel{}, fmt.Errorf("%w: %v", ErrPlainRefused, err)
		}
		return Channel{}, fmt.Errorf("%w: truncated plain answer: %v", ErrMalformedFlight, err)
	}
	if answer[0] != plainAccept {
		raw.Close()
		return Channel{}, fmt.Errorf("%w: plain answer byte %#x", ErrMalformedFlight, answer[0])
	}
	return plainChannel(PlainBindingValue(ri, answer[1:])), nil
}

// plainServer answers a plain open whose four prefix bytes have been read.
func plainServer(raw net.Conn) (*Conn, error) {
	ri := make([]byte, plainRandomLen)
	if _, err := io.ReadFull(raw, ri); err != nil {
		raw.Close()
		return nil, fmt.Errorf("%w: truncated plain open: %v", ErrMalformedFlight, err)
	}
	rr := make([]byte, plainRandomLen)
	if _, err := rand.Read(rr); err != nil {
		raw.Close()
		return nil, err
	}
	if _, err := raw.Write(append([]byte{plainAccept}, rr...)); err != nil {
		raw.Close()
		return nil, fmt.Errorf("session: write plain answer: %w", err)
	}
	return NewConn(raw, plainChannel(PlainBindingValue(ri, rr))), nil
}

func plainChannel(v [32]byte) Channel {
	return Channel{Name: ChannelPlain, Value: v, Send: lenFramedSend{}, Recv: lenFramedRecv{}}
}

// lenFramedSend and lenFramedRecv are the framing plain and tls13 share: T =
// len16 ‖ type ‖ body, 1 ≤ len ≤ 65,535, with no protection of its own (tls13
// carries it inside TLS application data, plain carries it bare).
type lenFramedSend struct{}

func (lenFramedSend) MaxPlaintext() int { return PlainMaxPlaintext }

func (lenFramedSend) Protect(pt []byte) ([]byte, error) {
	if len(pt) < 1 || len(pt) > PlainMaxPlaintext {
		return nil, fmt.Errorf("%w: message of %d bytes (1–%d)", ErrMalformedTransport, len(pt), PlainMaxPlaintext)
	}
	out := make([]byte, 2, 2+len(pt))
	binary.BigEndian.PutUint16(out, uint16(len(pt)))
	return append(out, pt...), nil
}

type lenFramedRecv struct{}

func (lenFramedRecv) ReadMessage(r io.Reader) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	m := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(r, m); err != nil {
		return nil, err
	}
	return m, nil
}

func (lenFramedRecv) Unprotect(m []byte) ([]byte, error) {
	if len(m) < 1 {
		return nil, fmt.Errorf("%w: empty message", ErrMalformedTransport)
	}
	return m, nil
}

// Accepting is what a listener serves: ecs always (the floor, §5), and
// each other binding only if it is enabled — plain only by its operator
// (§4.4 rule 3).
type Accepting struct {
	Plain bool
	TLS13 bool
}

// Accept runs the responder's side of whichever binding raw's first bytes
// open: "ECS", "ECP", or a TLS handshake record (0x16). "ECS" and "ECP"
// share two bytes, so the listener reads three before it decides. Anything
// else — a binding this listener did not enable included — is closed with no
// byte.
func Accept(raw net.Conn, a Accepting) (*Conn, error) {
	var head [4]byte
	if _, err := io.ReadFull(raw, head[:3]); err != nil {
		raw.Close()
		return nil, fmt.Errorf("%w: truncated first bytes: %v", ErrMalformedFlight, err)
	}
	switch {
	case head[0] == tlsHandshakeRecord && a.TLS13:
		return tls13Server(&replayConn{Conn: raw, head: head[:3]})
	case bytes.Equal(head[:3], offerPrefix[:3]):
		return Server(&replayConn{Conn: raw, head: head[:3]})
	case bytes.Equal(head[:3], plainPrefix[:3]) && a.Plain:
		if _, err := io.ReadFull(raw, head[3:]); err != nil {
			raw.Close()
			return nil, fmt.Errorf("%w: truncated plain open: %v", ErrMalformedFlight, err)
		}
		if head[3] != plainPrefix[3] {
			raw.Close()
			return nil, fmt.Errorf("%w: plain version %#x", ErrMalformedFlight, head[3])
		}
		return plainServer(raw)
	default:
		raw.Close()
		return nil, fmt.Errorf("%w: %q", ErrUnknownChannel, head[:3])
	}
}

// replayConn returns head before reading on, so a binding's responder reads
// its first flight whole after Accept looked at the front of it.
type replayConn struct {
	net.Conn
	head []byte
}

func (c *replayConn) Read(p []byte) (int, error) {
	if len(c.head) > 0 {
		n := copy(p, c.head)
		c.head = c.head[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}
