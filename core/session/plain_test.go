package session

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// TestPlainBindingValueIsTheDraftsHash: SHA-256 over the label and both
// randoms, in that order, recomputed here from the text rather than from the
// function under test.
func TestPlainBindingValueIsTheDraftsHash(t *testing.T) {
	ri := bytes.Repeat([]byte{0x11}, 32)
	rr := bytes.Repeat([]byte{0x22}, 32)
	want := sha256.Sum256(append(append([]byte("entity-core-plain/1"), ri...), rr...))
	if got := PlainBindingValue(ri, rr); got != want {
		t.Fatalf("binding value %x, want %x", got, want)
	}
	if PlainBindingValue(rr, ri) == want {
		t.Fatal("the binding value must not be symmetric in r_i and r_r")
	}
	t.Logf("vector: r_i=11×32 r_r=22×32 → %s", hex.EncodeToString(want[:]))
}

func plainPair(t *testing.T, a Accepting) (cli, srv *Conn, cliErr, srvErr error) {
	t.Helper()
	// TCP, not net.Pipe: a refusal is a close after the open was written,
	// which a synchronous pipe reports as a failed write instead.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		y, err := ln.Accept()
		if err != nil {
			srvErr = err
			return
		}
		_ = y.SetDeadline(time.Now().Add(5 * time.Second))
		srv, srvErr = Accept(y, a)
	}()
	x, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = x.SetDeadline(time.Now().Add(5 * time.Second))
	cli, cliErr = PlainClient(x)
	<-done
	return
}

// TestPlainEstablishesAndCarriesLayerS: both ends compute one fresh value,
// name the channel plain, and carry a stream larger than one message.
func TestPlainEstablishesAndCarriesLayerS(t *testing.T) {
	cli, srv, ce, se := plainPair(t, Accepting{Plain: true})
	if ce != nil || se != nil {
		t.Fatalf("establish: client %v server %v", ce, se)
	}
	if cli.Channel() != ChannelPlain || srv.Channel() != ChannelPlain {
		t.Fatalf("channel %q / %q", cli.Channel(), srv.Channel())
	}
	if cli.Binding() != srv.Binding() || cli.Binding() == ([32]byte{}) {
		t.Fatalf("binding values differ or are zero: %x %x", cli.Binding(), srv.Binding())
	}
	payload := make([]byte, 3*65534+7) // the largest DATA body is 65,534
	_, _ = rand.Read(payload)
	go func() { _, _ = cli.Write(payload); _ = cli.CloseWrite() }()
	got, err := io.ReadAll(srv)
	if err != nil || !bytes.Equal(got, payload) || !srv.PeerClosed() {
		t.Fatalf("read %d of %d bytes, err %v, closed %v", len(got), len(payload), err, srv.PeerClosed())
	}

	cli2, _, _, _ := plainPair(t, Accepting{Plain: true})
	if cli2.Binding() == cli.Binding() {
		t.Fatal("two connections share a binding value: C-0 is fresh randomness from each end")
	}
}

// TestPlainLargestMessageOnTheWire: a full DATA message is len16 = 65,535,
// type then 65,534 body bytes, and nothing larger leaves.
func TestPlainLargestMessageOnTheWire(t *testing.T) {
	m, err := lenFramedSend{}.Protect(append([]byte{TypeData}, make([]byte, 65534)...))
	if err != nil || len(m) != 2+65535 || m[0] != 0xff || m[1] != 0xff {
		t.Fatalf("largest message: len %d err %v", len(m), err)
	}
	if _, err := (lenFramedSend{}).Protect(make([]byte, 65536)); !errors.Is(err, ErrMalformedTransport) {
		t.Fatalf("an over-long plain message was protected: %v", err)
	}
	if _, err := (lenFramedRecv{}).Unprotect(nil); !errors.Is(err, ErrMalformedTransport) {
		t.Fatalf("an empty plain message was accepted: %v", err)
	}
}

// TestPlainRefusedUnlessEnabled is §4.4 rule 3 and §9's first plain row:
// "ECP" at a responder that has not enabled plain closes with no byte.
func TestPlainRefusedUnlessEnabled(t *testing.T) {
	_, _, ce, se := plainPair(t, Accepting{})
	if !errors.Is(ce, ErrPlainRefused) {
		t.Fatalf("client: %v, want ErrPlainRefused", ce)
	}
	if !errors.Is(se, ErrUnknownChannel) {
		t.Fatalf("server: %v, want ErrUnknownChannel", se)
	}
}

// TestAcceptClosesWithNoByteOnAnUnknownOpen: a plain version this build
// does not run, and bytes that open no binding, are closed with no byte.
func TestAcceptClosesWithNoByteOnAnUnknownOpen(t *testing.T) {
	for _, open := range [][]byte{
		append([]byte("ECP\x02"), make([]byte, 32)...),
		[]byte("XYZ\x01"),
	} {
		x, y := net.Pipe()
		_ = x.SetDeadline(time.Now().Add(5 * time.Second))
		go func() { _, _ = x.Write(open) }()
		go func() { _, _ = Accept(y, Accepting{Plain: true}) }()
		if n, err := x.Read(make([]byte, 1)); n != 0 || err == nil {
			t.Fatalf("open %q: responder wrote %d byte(s), err %v", open, n, err)
		}
	}
}

// TestAcceptStillServesECS: the listener that reads three bytes to pick a
// binding hands ecs its whole first flight.
func TestAcceptStillServesECS(t *testing.T) {
	x, y := net.Pipe()
	_ = x.SetDeadline(time.Now().Add(10 * time.Second))
	_ = y.SetDeadline(time.Now().Add(10 * time.Second))
	type res struct {
		c   *Conn
		err error
	}
	ch := make(chan res, 1)
	go func() { c, err := Accept(y, Accepting{Plain: true}); ch <- res{c, err} }()
	cli, err := Client(x)
	if err != nil {
		t.Fatalf("ecs client through Accept: %v", err)
	}
	r := <-ch
	if r.err != nil || r.c.Channel() != ChannelECS || r.c.Binding() != cli.Binding() {
		t.Fatalf("ecs server through Accept: %v channel %q", r.err, r.c.Channel())
	}
}

// TestPlainBindingValueKeystoneVector pins keystone's known-answer vector for
// §4.4's binding value as a literal (keystone
// ROUTING-2026-10-15-a-entity-system-architecture-plain-holds-but-a-signed-answer-is-not-bound-to-the-presentation-it-answers,
// §2), so it is computed at a second seat rather than re-derived from go's own
// construction: r_i = 00×32, r_r = 01×32.
func TestPlainBindingValueKeystoneVector(t *testing.T) {
	const want = "917fd699dcdbc1a6859d60c57d76af31237ff191ecf8a9603929992367b323b5"
	got := PlainBindingValue(bytes.Repeat([]byte{0x00}, 32), bytes.Repeat([]byte{0x01}, 32))
	if hex.EncodeToString(got[:]) != want {
		t.Fatalf("binding value %x, keystone's vector %s", got, want)
	}
}
