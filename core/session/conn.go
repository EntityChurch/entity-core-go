package session

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// MaxSessionAge is how long one exchange's keys may serve (§4.0 Rekey and
// replacement): Rekey() gives forward secrecy but no healing, so a session is
// replaced by a fresh exchange after at most 24 hours. Conn sends CLOSE when
// it is reached; the caller dials again.
const MaxSessionAge = 24 * time.Hour

// rekeyPoll is how often the writer's timer looks at the current key's age.
// RekeyAt is a minute inside RekeyAge, so a poll this coarse still retires
// every key within the 10-minute bound.
const rekeyPoll = 15 * time.Second

// Conn is one established session over an ordered byte stream (§4.0): a
// net.Conn whose Read returns the peer's DATA bodies and whose Write seals
// DATA transport messages. Everything after the handshake crosses as
// transport messages; nothing crosses in the clear.
//
// Writes are sealed and written under one lock, in nonce order (§6.11 (a′)).
// A timer sends REKEY within 10 minutes of a key's first use whether or not
// anything else is written (core rev 5: eager). A message that fails to
// decrypt or is malformed ends the session: the transport is closed and
// nothing is sent, because nothing sent would answer authentically.
type Conn struct {
	raw     net.Conn
	binding [32]byte
	started time.Time

	wmu      sync.Mutex
	snd      *Sender
	sentEnd  bool // CLOSE sent, or the session failed
	writeErr error

	rmu  sync.Mutex
	rcv  *Receiver
	rbuf []byte
	rerr error

	stop      chan struct{}
	closeOnce sync.Once
}

// ErrSessionEnded is a Write after this end sent CLOSE or the session failed.
var ErrSessionEnded = errors.New("session: ended")

func newConn(raw net.Conn, s *Session) *Conn {
	c := &Conn{
		raw:     raw,
		binding: s.Binding,
		started: time.Now(),
		snd:     NewSender(s.Send),
		rcv:     NewReceiver(s.Recv),
		stop:    make(chan struct{}),
	}
	go c.rekeyTimer()
	return c
}

// Client runs the initiator's flights over raw (offer ‖ len16(M1) ‖ M1, then
// the responder's flight 2) and returns the established session. It offers
// the one suite this build runs. A refusal (0xFF), a retry the initiator did
// not ask for, or any failure in M2 ends the exchange; raw is closed. The
// caller bounds the exchange with raw's deadline.
func Client(raw net.Conn) (*Conn, error) {
	offer, err := EncodeOffer([]string{SuiteName})
	if err != nil {
		return nil, err
	}
	init, err := NewInitiator(offer, 0)
	if err != nil {
		return nil, err
	}
	m1, err := init.WriteM1()
	if err != nil {
		return nil, err
	}
	if _, err := raw.Write(EncodeFlight1(offer, m1)); err != nil {
		return nil, fmt.Errorf("session: write flight 1: %w", err)
	}
	f2, err := ReadFlight2(raw, 1, false)
	if err != nil {
		raw.Close()
		return nil, err
	}
	// One suite offered, so a retry (k ≥ 1) was refused by ReadFlight2.
	s, err := init.ReadM2(f2.M2)
	if err != nil {
		raw.Close()
		return nil, err
	}
	return newConn(raw, s), nil
}

// Server runs the responder's side: it reads flight 1 and answers it. A
// malformed flight 1 is closed with no byte (ErrMalformedFlight). A
// well-formed offer whose offer[0] this build does not run is answered with
// a retry under the first offered suite it does run — reading the
// initiator's fresh M1′ — or with 0xFF, and closed. A failure producing M2
// closes with no byte. On success the responder's flight 2 has been written;
// the caller writes its first frame (the hello) next.
func Server(raw net.Conn) (*Conn, error) {
	f1, err := ReadFlight1(raw, Supported)
	if err != nil {
		raw.Close()
		return nil, err
	}
	retry := 0
	m1 := f1.M1
	if m1 == nil {
		idx := SelectSuite(f1.Suites, Supported)
		if idx < 0 {
			_, _ = raw.Write([]byte{Flight2Answer(-1)})
			raw.Close()
			return nil, ErrNoCommonSuite
		}
		if _, err := raw.Write([]byte{Flight2Answer(idx)}); err != nil {
			raw.Close()
			return nil, err
		}
		if m1, err = readMessage(raw, M1Len); err != nil {
			raw.Close()
			return nil, err
		}
		retry = idx
	}
	resp, err := NewResponder(f1.Offer, retry)
	if err != nil {
		raw.Close()
		return nil, err
	}
	if err := resp.ReadM1(m1); err != nil {
		raw.Close()
		return nil, err
	}
	m2, s, err := resp.WriteM2()
	if err != nil {
		raw.Close()
		return nil, err
	}
	if _, err := raw.Write(append([]byte{Flight2Answer(0)}, EncodeMessage(m2)...)); err != nil {
		raw.Close()
		return nil, fmt.Errorf("session: write flight 2: %w", err)
	}
	return newConn(raw, s), nil
}

// Binding is the session's channel binding — the final handshake hash h,
// which both identity proofs sign (S-2).
func (c *Conn) Binding() [32]byte { return c.binding }

// Read returns DATA bodies in order. A REKEY is applied and skipped. The
// peer's CLOSE ends its direction: Read returns io.EOF once what preceded it
// has been read. Any decryption failure or malformed message ends the
// session and closes the transport.
func (c *Conn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for len(c.rbuf) == 0 {
		if c.rerr != nil {
			return 0, c.rerr
		}
		var l [2]byte
		if _, err := io.ReadFull(c.raw, l[:]); err != nil {
			c.rerr = err
			return 0, err
		}
		ct := make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(c.raw, ct); err != nil {
			c.rerr = err
			return 0, err
		}
		typ, body, err := c.rcv.Open(ct)
		if err != nil {
			c.rerr = err
			c.fail()
			return 0, err
		}
		switch typ {
		case TypeData:
			c.rbuf = append(c.rbuf, body...)
		case TypeClose:
			c.rerr = io.EOF
		}
	}
	n := copy(p, c.rbuf)
	c.rbuf = c.rbuf[n:]
	return n, nil
}

// Write seals p as DATA, split across transport messages of at most
// MaxPlaintext − 1 body bytes, each written whole (one WebSocket message per
// transport message on a message binding). A REKEY goes first when one is
// due.
func (c *Conn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.sentEnd {
		if c.writeErr != nil {
			return 0, c.writeErr
		}
		return 0, ErrSessionEnded
	}
	written := 0
	for len(p) > 0 || written == 0 {
		n := len(p)
		if n > MaxPlaintext-1 {
			n = MaxPlaintext - 1
		}
		if err := c.sealLocked(TypeData, p[:n]); err != nil {
			return written, err
		}
		written += n
		p = p[n:]
		if n == 0 {
			break
		}
	}
	return written, nil
}

func (c *Conn) sealLocked(typ byte, body []byte) error {
	ts, err := c.snd.Seal(typ, body, 0)
	if err != nil {
		return err
	}
	for _, t := range ts {
		if _, err := c.raw.Write(t); err != nil {
			c.sentEnd, c.writeErr = true, err
			return err
		}
	}
	return nil
}

// rekeyTimer sends REKEY when the current key reaches RekeyAt, idle or not,
// and ends the session at MaxSessionAge.
func (c *Conn) rekeyTimer() {
	t := time.NewTicker(rekeyPoll)
	defer t.Stop()
	for {
		select {
		case <-c.stop:
			return
		case now := <-t.C:
			if now.Sub(c.started) >= MaxSessionAge {
				_ = c.Close()
				return
			}
			c.wmu.Lock()
			if at, ok := c.snd.RekeyAt(); ok && !c.sentEnd && !now.Before(at) {
				if rk, err := c.snd.Rekey(); err == nil {
					if _, err := c.raw.Write(rk); err != nil {
						c.sentEnd, c.writeErr = true, err
					}
				}
			}
			c.wmu.Unlock()
		}
	}
}

// RekeyNow sends a REKEY immediately — the clock seam a check uses to drive
// the timer's path without waiting ten minutes.
func (c *Conn) RekeyNow() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.sentEnd {
		return ErrSessionEnded
	}
	rk, err := c.snd.Rekey()
	if err != nil {
		return err
	}
	_, err = c.raw.Write(rk)
	return err
}

// fail ends the session after a receive failure: the transport is closed and
// nothing is sent.
func (c *Conn) fail() {
	c.wmu.Lock()
	c.sentEnd = true
	c.wmu.Unlock()
	c.closeOnce.Do(func() {
		close(c.stop)
		c.raw.Close()
	})
}

// CloseWrite sends CLOSE for this direction and keeps reading: the first
// half of §4.0's two-phase close. Nothing more may be written.
func (c *Conn) CloseWrite() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.sentEnd {
		return nil
	}
	err := c.sealLocked(TypeClose, nil)
	c.sentEnd = true
	return err
}

// PeerClosed reports whether the peer's CLOSE has been received: an io.EOF
// from Read after it is a clean close, not a truncation.
func (c *Conn) PeerClosed() bool { return c.rcv.Closed() }

// Close sends CLOSE for this direction, if it has not been sent, and closes
// the transport.
func (c *Conn) Close() error {
	c.wmu.Lock()
	if !c.sentEnd {
		_ = c.sealLocked(TypeClose, nil)
		c.sentEnd = true
	}
	c.wmu.Unlock()
	var err error
	c.closeOnce.Do(func() {
		close(c.stop)
		err = c.raw.Close()
	})
	return err
}

func (c *Conn) LocalAddr() net.Addr                { return c.raw.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr               { return c.raw.RemoteAddr() }
func (c *Conn) SetDeadline(t time.Time) error      { return c.raw.SetDeadline(t) }
func (c *Conn) SetReadDeadline(t time.Time) error  { return c.raw.SetReadDeadline(t) }
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }
