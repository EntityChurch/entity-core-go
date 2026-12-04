package session

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// pair runs Client and Server over a net.Pipe and returns both ends.
func pair(t *testing.T) (cli, srv *Conn, rawCli, rawSrv net.Conn) {
	t.Helper()
	a, b := net.Pipe()
	type res struct {
		c   *Conn
		err error
	}
	ch := make(chan res, 1)
	go func() { c, err := Server(b); ch <- res{c, err} }()
	cli, err := Client(a)
	if err != nil {
		t.Fatal(err)
	}
	r := <-ch
	if r.err != nil {
		t.Fatal(r.err)
	}
	if cli.Binding() != r.c.Binding() {
		t.Fatal("the two ends disagree on h")
	}
	return cli, r.c, a, b
}

func TestConnCarriesBothDirectionsAcrossFrames(t *testing.T) {
	cli, srv, _, _ := pair(t)
	big := make([]byte, 3*ECSMaxPlaintext+17) // spans four transport messages
	_, _ = rand.Read(big)
	done := make(chan error, 1)
	go func() {
		_, err := cli.Write(big)
		if err == nil {
			_, err = cli.Write([]byte("and after"))
		}
		done <- err
	}()
	got := make([]byte, len(big)+len("and after"))
	if _, err := io.ReadFull(srv, got); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[:len(big)], big) || string(got[len(big):]) != "and after" {
		t.Fatal("the byte stream did not survive the session")
	}
	go func() { _, _ = srv.Write([]byte("back")) }()
	b := make([]byte, 4)
	if _, err := io.ReadFull(cli, b); err != nil || string(b) != "back" {
		t.Fatalf("responder → initiator: %q %v", b, err)
	}
}

// TestConnCloseIsEOF: a CLOSE ends the sender's direction; the receiver reads
// what preceded it, then io.EOF.
func TestConnCloseIsEOF(t *testing.T) {
	cli, srv, _, _ := pair(t)
	go func() {
		_, _ = cli.Write([]byte("last"))
		_ = cli.Close()
	}()
	b, err := io.ReadAll(srv)
	if string(b) != "last" || err != nil {
		t.Fatalf("read %q, %v; want \"last\" then EOF", b, err)
	}
}

// TestConnTamperEndsTheSession: one flipped ciphertext bit ends the session;
// the receiver sends nothing and closes the transport (K-13).
func TestConnTamperEndsTheSession(t *testing.T) {
	cliRaw, x := net.Pipe()
	y, srvRaw := net.Pipe()
	// The proxy: initiator → responder byte by byte, flipping one bit inside
	// the first transport message's ciphertext; the other direction verbatim.
	flight1 := 4 + 1 + 1 + len(SuiteName) + 2 + M1Len
	go func() {
		one := make([]byte, 1)
		for seen := 1; ; seen++ {
			if _, err := x.Read(one); err != nil {
				y.Close()
				return
			}
			if seen == flight1+2+5 {
				one[0] ^= 0x01
			}
			if _, err := y.Write(one); err != nil {
				return
			}
		}
	}()
	go func() { _, _ = io.Copy(x, y) }()
	type res struct {
		c   *Conn
		err error
	}
	ch := make(chan res, 1)
	go func() { c, err := Server(srvRaw); ch <- res{c, err} }()
	cli, err := Client(cliRaw)
	if err != nil {
		t.Fatal(err)
	}
	r := <-ch
	if r.err != nil {
		t.Fatal(r.err)
	}
	go func() { _, _ = cli.Write([]byte("tampered")) }()
	_ = r.c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := r.c.Read(make([]byte, 16)); err == nil {
		t.Fatal("a tampered transport message was accepted")
	}
	if _, err := r.c.Write([]byte("x")); !errors.Is(err, ErrSessionEnded) {
		t.Fatalf("after a failed decryption the session must be over; Write = %v", err)
	}
}

// TestServerClosesAMalformedFlight1WithNoByte (K-1).
func TestServerClosesAMalformedFlight1WithNoByte(t *testing.T) {
	a, b := net.Pipe()
	errc := make(chan error, 1)
	go func() { _, err := Server(b); errc <- err }()
	go func() { _, _ = a.Write([]byte("GET / HTTP/1.1\r\n\r\n")) }()
	_ = a.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, rerr := a.Read(make([]byte, 1))
	if n != 0 || rerr == nil {
		t.Fatalf("the responder answered a malformed flight 1 (%d bytes)", n)
	}
	if err := <-errc; !errors.Is(err, ErrMalformedFlight) {
		t.Fatalf("Server = %v, want ErrMalformedFlight", err)
	}
}

// TestServerRetriesUnderTheFirstSupportedSuite (K-12): offered [unknown,
// suite], the responder answers retry 0x01, and the handshake completes under
// P′ with a fresh M1′.
func TestServerRetriesUnderTheFirstSupportedSuite(t *testing.T) {
	a, b := net.Pipe()
	ch := make(chan error, 1)
	var srv *Conn
	go func() {
		var err error
		srv, err = Server(b)
		ch <- err
	}()
	offer, _ := EncodeOffer([]string{"Unknown_suite", SuiteName})
	i0, _ := NewInitiator(offer, 0)
	m1, _ := i0.WriteM1()
	go func() { _, _ = a.Write(EncodeFlight1(offer, m1)) }()
	f2, err := ReadFlight2(a, 2, false)
	if err != nil || f2.Retry != 1 {
		t.Fatalf("want retry 0x01, got %+v %v", f2, err)
	}
	i1, _ := NewInitiator(offer, 1)
	m1b, _ := i1.WriteM1()
	if bytes.Equal(m1, m1b) {
		t.Fatal("M1′ must carry a fresh ephemeral")
	}
	go func() { _, _ = a.Write(EncodeMessage(m1b)) }()
	f2b, err := ReadFlight2(a, 2, true)
	if err != nil {
		t.Fatal(err)
	}
	s, err := i1.ReadM2(f2b.M2)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-ch; err != nil {
		t.Fatal(err)
	}
	if s.Binding != srv.Binding() {
		t.Fatal("retry: the ends disagree on h")
	}
}

// TestConnIgnoresCarrierBoundaries is K-36 (core rev 9, rev 10 A-27) at the
// session: two short transport messages written as one carrier write, and one
// transport message split across two writes, both read as the stream they
// carry. The reader frames by len16 over a byte stream, so a carrier's message
// boundaries carry no meaning.
func TestConnIgnoresCarrierBoundaries(t *testing.T) {
	cli, srv, rawCli, _ := pair(t)
	a, err := cli.snd.Seal(TypeData, []byte("one"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := cli.snd.Seal(TypeData, []byte("two"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := cli.snd.Seal(TypeData, []byte("three"))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _ = rawCli.Write(append(append([]byte(nil), a...), b...)) // two in one
		_, _ = rawCli.Write(c[:3])                                   // one in two
		_, _ = rawCli.Write(c[3:])
	}()
	got := make([]byte, len("onetwothree"))
	if _, err := io.ReadFull(srv, got); err != nil || string(got) != "onetwothree" {
		t.Fatalf("carrier boundaries changed the stream: %q %v", got, err)
	}
}

// TestDrainEndsAtTheInitiatorsClose: a refused authenticate's drain sends
// CLOSE, discards what still arrives, and ends at the initiator's CLOSE, not
// at its deadline (-42-A DRAFT 6 §4.2, K-02c-3), over ecs and tls13.
// Mutation: drain raw bytes (io.Copy) → the drain runs to its deadline.
func TestDrainEndsAtTheInitiatorsClose(t *testing.T) {
	const deadline = 5 * time.Second
	ecsCli, ecsSrv, _, _ := pair(t)
	tlsCli, tlsSrv, ce, se := tlsPair(t, Accepting{TLS13: true}, nil)
	if ce != nil || se != nil {
		t.Fatalf("tls13 establish: client %v server %v", ce, se)
	}
	for _, c := range []struct {
		name     string
		cli, srv *Conn
	}{{"ecs", ecsCli, ecsSrv}, {"tls13", tlsCli, tlsSrv}} {
		t.Run(c.name, func(t *testing.T) {
			sent := make(chan error, 1)
			go func() {
				// The initiator reads the responder's CLOSE, then sends what
				// it had pipelined, then its own CLOSE.
				if _, err := io.ReadAll(c.cli); err != nil {
					sent <- err
					return
				}
				if !c.cli.PeerClosed() {
					sent <- errors.New("the drain did not send CLOSE first")
					return
				}
				_, err := c.cli.Write(make([]byte, 3*ECSMaxPlaintext))
				if err == nil {
					err = c.cli.CloseWrite()
				}
				sent <- err
			}()
			start := time.Now()
			c.srv.Drain(deadline)
			took := time.Since(start)
			if err := <-sent; err != nil {
				t.Fatal(err)
			}
			if took > deadline/2 {
				t.Fatalf("the drain took %s: it ran to its deadline instead of ending at the initiator's CLOSE", took)
			}
		})
	}
}

// TestDrainEndsAtItsDeadline is the drain's other declared end (-42-A DRAFT 6
// §4.2): an initiator that reads the responder's CLOSE and keeps writing,
// never sending its own CLOSE, does not hold the session past the deadline.
// The transport ends then, and the initiator sees it end. No wire row drives
// this end: its bound is declared and no wire carries it (DRAFT 6 §4).
func TestDrainEndsAtItsDeadline(t *testing.T) {
	const deadline = 300 * time.Millisecond
	ecsCli, ecsSrv, _, _ := pair(t)
	tlsCli, tlsSrv, ce, se := tlsPair(t, Accepting{TLS13: true}, nil)
	if ce != nil || se != nil {
		t.Fatalf("tls13 establish: client %v server %v", ce, se)
	}
	for _, c := range []struct {
		name     string
		cli, srv *Conn
	}{{"ecs", ecsCli, ecsSrv}, {"tls13", tlsCli, tlsSrv}} {
		t.Run(c.name, func(t *testing.T) {
			stop := make(chan struct{})
			done := make(chan struct{})
			go func() {
				// Read the responder's CLOSE (net.Pipe has no buffer, so
				// an unread CLOSE would block the responder), then keep
				// writing and never CLOSE, until the transport ends.
				defer close(done)
				if _, err := io.ReadAll(c.cli); err != nil || !c.cli.PeerClosed() {
					t.Errorf("the drain did not send CLOSE first (read err %v)", err)
					return
				}
				chunk := make([]byte, 1024)
				for {
					select {
					case <-stop:
						return
					default:
					}
					if _, err := c.cli.Write(chunk); err != nil {
						return
					}
					time.Sleep(20 * time.Millisecond)
				}
			}()
			ended := make(chan time.Duration, 1)
			start := time.Now()
			go func() { c.srv.Drain(deadline); ended <- time.Since(start) }()
			select {
			case took := <-ended:
				if took < deadline/2 {
					t.Fatalf("the drain ended after %s, before its %s deadline, with the initiator still writing", took, deadline)
				}
			case <-time.After(10 * deadline):
				close(stop)
				t.Fatalf("the drain did not end within %s of its %s deadline", 10*deadline, deadline)
			}
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				close(stop)
				t.Fatal("the initiator's writes did not fail after the drain ended: the transport was not closed")
			}
		})
	}
}
