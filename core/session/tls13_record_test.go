package session

import (
	"bytes"
	"io"
	"net"
	"testing"
)

// readerConn is a net.Conn whose reads come from r and that counts them.
type readerConn struct {
	net.Conn
	r    io.Reader
	read int
}

func (c *readerConn) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.read += n
	return n, err
}

// TestRecordConnHoldsNothingPastTheRecord is -42-A DRAFT 5 K-02b-3 at the
// tls13 responder: however large a read crypto/tls asks for, no byte past
// the end of the record being read is taken from the socket, so what a
// responder holds before it decides is bounded by that record.
func TestRecordConnHoldsNothingPastTheRecord(t *testing.T) {
	rec := func(body int, fill byte) []byte {
		b := []byte{0x17, 0x03, 0x03, byte(body >> 8), byte(body)}
		return append(b, bytes.Repeat([]byte{fill}, body)...)
	}
	first, second := rec(300, 0xaa), rec(700, 0xbb)
	raw := &readerConn{r: bytes.NewReader(append(append([]byte(nil), first...), second...))}
	c := &recordConn{Conn: raw}

	buf := make([]byte, 1<<16)
	var got []byte
	for len(got) < len(first) {
		n, err := c.Read(buf)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		got = append(got, buf[:n]...)
		if raw.read > len(first) {
			t.Fatalf("took %d bytes from the socket while reading a %d-byte record", raw.read, len(first))
		}
	}
	if !bytes.Equal(got, first) {
		t.Fatalf("first record read back differently")
	}
	rest, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("read rest: %v", err)
	}
	if !bytes.Equal(rest, second) {
		t.Fatalf("second record: got %d bytes, want %d", len(rest), len(second))
	}
}

// A record with an empty body ends at its header.
func TestRecordConnEmptyRecord(t *testing.T) {
	stream := append([]byte{0x17, 0x03, 0x03, 0, 0}, 0x17, 0x03, 0x03, 0, 1, 0x42)
	raw := &readerConn{r: bytes.NewReader(stream)}
	c := &recordConn{Conn: raw}
	buf := make([]byte, 64)
	var got []byte
	for len(got) < 5 {
		n, err := c.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, buf[:n]...)
	}
	if raw.read != 5 {
		t.Fatalf("an empty record took %d bytes, want 5", raw.read)
	}
	rest, _ := io.ReadAll(c)
	if len(rest) != 6 {
		t.Fatalf("next record: %d bytes, want 6", len(rest))
	}
}
