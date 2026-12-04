package session

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
)

// fixtureBinding is a test-only binding that does not encrypt: len16 ‖
// plaintext, the framing shape of tls13's application data, with a small
// largest plaintext so DATA splits. It exists to prove layer S runs over any
// binding — nothing in Sender, Receiver or Conn may know which one it has.
type fixtureBinding struct{ max int }

func (f fixtureBinding) MaxPlaintext() int { return f.max }

func (f fixtureBinding) Protect(pt []byte) ([]byte, error) {
	if len(pt) > f.max {
		return nil, fmt.Errorf("%w: fixture plaintext of %d", ErrMalformedTransport, len(pt))
	}
	out := make([]byte, 2, 2+len(pt))
	binary.BigEndian.PutUint16(out, uint16(len(pt)))
	return append(out, pt...), nil
}

func (fixtureBinding) ReadMessage(r io.Reader) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	m := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err := io.ReadFull(r, m)
	return m, err
}

func (fixtureBinding) Unprotect(m []byte) ([]byte, error) { return m, nil }

func fixtureChannel(max int) Channel {
	b := fixtureBinding{max}
	return Channel{Name: "fixture", Value: [32]byte{0xf1}, Send: b, Recv: b}
}

func fixturePair(max int) (cli, srv *Conn, rawCli, rawSrv net.Conn) {
	a, b := net.Pipe()
	return NewConn(a, fixtureChannel(max)), NewConn(b, fixtureChannel(max)), a, b
}

// TestLayerSRunsOverAnyBinding: the stream splits at the binding's largest
// DATA body, the channel's name and value reach layer A unchanged, and CLOSE
// is the end of a direction.
func TestLayerSRunsOverAnyBinding(t *testing.T) {
	cli, srv, _, rawSrv := fixturePair(10) // 9 body bytes per message
	if cli.Channel() != "fixture" || cli.Binding() != [32]byte{0xf1} {
		t.Fatalf("channel %q value %x", cli.Channel(), cli.Binding())
	}
	payload := make([]byte, 100)
	_, _ = rand.Read(payload)
	go func() { _, _ = cli.Write(payload); _ = cli.CloseWrite() }()

	// Read the wire, not the Conn: every message is at most 2 + 10 bytes.
	var wire bytes.Buffer
	for {
		m, err := fixtureBinding{}.ReadMessage(rawSrv)
		if err != nil {
			t.Fatal(err)
		}
		if len(m) > 10 || len(m) == 0 {
			t.Fatalf("message of %d plaintext bytes", len(m))
		}
		if m[0] == TypeClose {
			break
		}
		wire.Write(m[1:])
	}
	if !bytes.Equal(wire.Bytes(), payload) {
		t.Fatal("layer S did not carry the stream over the fixture binding")
	}
	_ = srv
}

// TestLayerSCloseIsTheEndOverAnyBinding: a direction that ends with CLOSE is
// io.EOF and PeerClosed; one that ends without it is a truncation, whatever
// the binding's own transport reports (channel C-5).
func TestLayerSCloseIsTheEndOverAnyBinding(t *testing.T) {
	cli, srv, _, _ := fixturePair(64)
	go func() { _, _ = cli.Write([]byte("hi")); _ = cli.CloseWrite() }()
	got, err := io.ReadAll(srv)
	if err != nil || string(got) != "hi" || !srv.PeerClosed() {
		t.Fatalf("closed: %q %v closed=%v", got, err, srv.PeerClosed())
	}

	cli, srv, rawCli, _ := fixturePair(64)
	go func() { _, _ = cli.Write([]byte("hi")); _ = rawCli.Close() }()
	got, _ = io.ReadAll(srv)
	if string(got) != "hi" || srv.PeerClosed() {
		t.Fatalf("truncated: %q closed=%v — an end with no CLOSE is not a close", got, srv.PeerClosed())
	}
}

// TestLayerSRefusesMalformedOverAnyBinding: the type rules are layer S's,
// so a binding that delivers a well-protected message of an unknown type, a
// CLOSE with a body, or an empty plaintext still ends the session.
func TestLayerSRefusesMalformedOverAnyBinding(t *testing.T) {
	for _, pt := range [][]byte{{}, {0x00, 'a'}, {0x03}, {TypeClose, 'a'}} {
		_, srv, rawCli, _ := fixturePair(64)
		m, _ := fixtureBinding{64}.Protect(pt)
		go func() { _, _ = rawCli.Write(m) }()
		if _, err := srv.Read(make([]byte, 8)); !errors.Is(err, ErrMalformedTransport) {
			t.Fatalf("plaintext %x: got %v, want ErrMalformedTransport", pt, err)
		}
	}
}
