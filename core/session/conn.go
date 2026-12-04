package session

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// MaxSessionAge is how long this peer lets one exchange's keys serve: a
// session's lifetime is the peer's, and replacing it by a fresh exchange
// (RECOMMENDED within 24 hours, §4.0) bounds what one session's keys expose.
// Conn closes when it is reached; the caller dials again.
const MaxSessionAge = 24 * time.Hour

// agePoll is how often Conn looks at its age.
const agePoll = time.Minute

// Conn is one established session over an ordered byte stream (§4.0): a
// net.Conn whose Read returns the peer's DATA bodies and whose Write seals
// DATA transport messages. Everything after the handshake crosses as
// transport messages; nothing crosses in the clear.
//
// Writes are sealed and written under one lock, in nonce order (§6.11 (a′)).
// A message that fails to decrypt or is malformed ends the session: the
// transport is closed and nothing is sent, because nothing sent would answer
// authentically.
type Conn struct {
	raw     net.Conn
	channel string
	suite   string
	binding [32]byte
	started time.Time

	wmu      sync.Mutex
	snd      *Sender
	sentEnd  bool // CLOSE sent, or the session failed
	writeErr error

	rmu  sync.Mutex
	recv Unprotector
	rcv  *Receiver
	rbuf []byte
	rerr error
	// rd is what transport messages are read from: raw, or for a tls13
	// responder raw behind a buffer that takes each TLS record's plaintext
	// whole, so what is held past a frame is visible to Buffered.
	rd *bufio.Reader

	stop      chan struct{}
	closeOnce sync.Once
}

// ErrSessionEnded is a Write after this end sent CLOSE or the session failed.
var ErrSessionEnded = errors.New("session: ended")

// NewConn runs layer S over an established channel on raw. The binding's
// exchange is done: whatever it wrote and read on raw is behind it, and the
// caller writes its first frame next. ecs establishes through Client and
// Server; another binding establishes its own channel and hands it here.
func NewConn(raw net.Conn, ch Channel) *Conn {
	c := &Conn{
		raw:     raw,
		channel: ch.Name,
		suite:   ch.Suite,
		binding: ch.Value,
		started: time.Now(),
		snd:     NewSender(ch.Send),
		recv:    ch.Recv,
		rcv:     NewReceiver(ch.Recv),
		stop:    make(chan struct{}),
	}
	go c.ageTimer()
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
	return NewConn(raw, s.Channel()), nil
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
	return NewConn(raw, s.Channel()), nil
}

// Binding is the channel's binding value (for ecs, the final handshake hash
// h), which both identity proofs sign (S-2).
func (c *Conn) Binding() [32]byte { return c.binding }

// Channel is the name of the binding the session runs over.
func (c *Conn) Channel() string { return c.channel }

// Suite is the binding's own negotiated suite (Channel.Suite).
func (c *Conn) Suite() string { return c.suite }

// Read returns DATA bodies in order. The peer's CLOSE ends its direction: Read returns io.EOF once what preceded it
// has been read. Any decryption failure or malformed message ends the
// session and closes the transport.
func (c *Conn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for len(c.rbuf) == 0 {
		if c.rerr != nil {
			return 0, c.rerr
		}
		var src io.Reader = c.raw
		if c.rd != nil {
			src = c.rd
		}
		msg, err := c.recv.ReadMessage(src)
		if err != nil {
			c.rerr = err
			return 0, err
		}
		typ, body, err := c.rcv.Open(msg)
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

// Buffered is the received plaintext not yet read: DATA from a transport
// message already opened, past what Read has returned, and for a tls13
// responder the rest of the TLS record already opened.
func (c *Conn) Buffered() int {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	n := len(c.rbuf)
	if c.rd != nil {
		n += c.rd.Buffered()
	}
	return n
}

// Write seals p as DATA, split across transport messages of at most the
// binding's largest DATA body, each written whole (one WebSocket message per
// transport message on a message binding).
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
		if max := c.snd.MaxBody(); n > max {
			n = max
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
	t, err := c.snd.Seal(typ, body)
	if err != nil {
		return err
	}
	if _, err := c.raw.Write(t); err != nil {
		c.sentEnd, c.writeErr = true, err
		return err
	}
	return nil
}

// ageTimer ends the session at MaxSessionAge.
func (c *Conn) ageTimer() {
	t := time.NewTicker(agePoll)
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
		}
	}
}

// Abort ends the session with no byte sent: no CLOSE, the transport ends
// (§4.0; -41-B G1, *"ends the session with no frame" means no byte*). A
// later Close sends nothing.
func (c *Conn) Abort() { c.fail() }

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

// Drain ends the session as a refused authenticate's does (core §4.2: the
// responder answers, then closes as §4.0 closes a session): it sends CLOSE,
// then reads and discards each transport message as it arrives, assembling
// no frame, and closes the transport at the other end's CLOSE, at the
// transport's end, at a message that does not open (§4.0 ends a session on
// it), or when the deadline within passes — and at nothing else (-42-A
// DRAFT 6, K-02c-3). Nothing read is held, so no byte count ends it (DRAFT
// 5, K-02b-4). Closing with input unread would reset the transport, and a
// reset can destroy the refusal already sent before the other end reads it.
func (c *Conn) Drain(within time.Duration) {
	c.wmu.Lock()
	if !c.sentEnd {
		_ = c.sealLocked(TypeClose, nil)
		c.sentEnd = true
	}
	c.wmu.Unlock()
	_ = c.raw.SetReadDeadline(time.Now().Add(within))
	var src io.Reader = c.raw
	if c.rd != nil {
		src = c.rd
	}
	for c.rerr == nil {
		msg, err := c.recv.ReadMessage(src)
		if err != nil {
			break
		}
		if typ, _, err := c.rcv.Open(msg); err != nil || typ == TypeClose {
			break
		}
	}
	_ = c.Close()
}

func (c *Conn) LocalAddr() net.Addr                { return c.raw.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr               { return c.raw.RemoteAddr() }
func (c *Conn) SetDeadline(t time.Time) error      { return c.raw.SetDeadline(t) }
func (c *Conn) SetReadDeadline(t time.Time) error  { return c.raw.SetReadDeadline(t) }
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }
