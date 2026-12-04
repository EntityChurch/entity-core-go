package session

import (
	"bytes"
	"errors"
	"testing"
)

func sessions(t *testing.T) (*Session, *Session) {
	t.Helper()
	offer := oneSuiteOffer(t)
	_, ie, re := vectorInputs()
	_, is, rs := runHandshake(t, offer, 0, ie, re)
	return is, rs
}

func open1(t *testing.T, r *Receiver, ts []byte) (byte, []byte, error) {
	t.Helper()
	ct, rest, ok := SplitTransport(ts)
	if !ok || len(rest) != 0 {
		t.Fatal("framing")
	}
	return r.Open(ct)
}

// TestBothDirections: each direction's nonce is its own count from zero, and
// the plaintext is type ‖ body.
func TestBothDirections(t *testing.T) {
	is, rs := sessions(t)
	pairs := []struct {
		s      *Sender
		r      *Receiver
		sc, rc *CipherState
	}{
		{NewSender(is.Channel().Send), NewReceiver(rs.Channel().Recv), is.Send, rs.Recv},
		{NewSender(rs.Channel().Send), NewReceiver(is.Channel().Recv), rs.Send, is.Recv},
	}
	for d, p := range pairs {
		for round := range 3 {
			ts, err := p.s.Seal(TypeData, []byte{byte(round)})
			if err != nil {
				t.Fatal(err)
			}
			if typ, body, err := open1(t, p.r, ts); err != nil || typ != TypeData || !bytes.Equal(body, []byte{byte(round)}) {
				t.Fatalf("dir %d round %d: %d %x %v", d, round, typ, body, err)
			}
			if p.sc.Nonce() != uint64(round+1) || p.rc.Nonce() != uint64(round+1) {
				t.Fatal("the nonce is the count of messages in that direction")
			}
		}
	}
}

func mustSeal(t *testing.T, s *Sender, typ byte, body []byte) []byte {
	t.Helper()
	ts, err := s.Seal(typ, body)
	if err != nil {
		t.Fatal(err)
	}
	return ts
}

// TestPlaintextIsTypeThenBody pins the layout (rev 12 S-1): the first byte
// of the decrypted plaintext is the type; there is no padding and no
// trailing type byte.
func TestPlaintextIsTypeThenBody(t *testing.T) {
	is, rs := sessions(t)
	ct, _, _ := SplitTransport(mustSeal(t, NewSender(is.Channel().Send), TypeData, []byte("ab")))
	pt, err := rs.Recv.DecryptWithAd(nil, ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, []byte{TypeData, 'a', 'b'}) {
		t.Fatalf("plaintext %x, want type ‖ body", pt)
	}
}

func TestMalformedTransport(t *testing.T) {
	seal := func(cs *CipherState, pt []byte) []byte {
		ct, _ := cs.EncryptWithAd(nil, pt)
		return ct
	}
	for _, c := range []struct {
		name string
		pt   []byte
		raw  []byte
		want error
	}{
		{"type zero", []byte{0, 'a'}, nil, ErrMalformedTransport},
		{"unknown type", []byte{0x04, 'a'}, nil, ErrMalformedTransport},
		{"revision 5's REKEY type", []byte{0x03}, nil, ErrMalformedTransport},
		{"CLOSE with a body", []byte{TypeClose, 'a'}, nil, ErrMalformedTransport},
		{"ciphertext of 16 bytes", nil, make([]byte, 16), ErrMalformedTransport},
		{"ciphertext over 65,535", nil, make([]byte, ECSMaxCiphertext+1), ErrMalformedTransport},
		{"a flipped tag", nil, nil, ErrDecrypt},
	} {
		t.Run(c.name, func(t *testing.T) {
			is, rs := sessions(t)
			r := NewReceiver(rs.Channel().Recv)
			ct := c.raw
			if c.pt != nil {
				ct = seal(is.Send, c.pt)
			}
			if c.pt == nil && c.raw == nil {
				ct = seal(is.Send, []byte{TypeData, 'a'})
				ct[len(ct)-1] ^= 1
			}
			if _, _, err := r.Open(ct); !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
}

// TestClose: a body may end in zeros; nothing may follow a CLOSE in its
// direction, at either end.
func TestClose(t *testing.T) {
	is, rs := sessions(t)
	s, r := NewSender(is.Channel().Send), NewReceiver(rs.Channel().Recv)
	ts := mustSeal(t, s, TypeData, []byte{'x', 0, 0})
	if _, body, err := open1(t, r, ts); err != nil || !bytes.Equal(body, []byte{'x', 0, 0}) {
		t.Fatalf("body: %x %v", body, err)
	}
	if _, err := s.Seal(TypeData, make([]byte, ECSMaxPlaintext)); !errors.Is(err, ErrMalformedTransport) {
		t.Fatalf("oversized plaintext sealed: %v", err)
	}
	ts = mustSeal(t, s, TypeClose, nil)
	if typ, _, err := open1(t, r, ts); err != nil || typ != TypeClose || !r.Closed() {
		t.Fatalf("CLOSE: %v", err)
	}
	if _, err := s.Seal(TypeData, []byte("late")); !errors.Is(err, ErrClosed) {
		t.Fatalf("sent after CLOSE: %v", err)
	}
	late, _ := is.Send.EncryptWithAd(nil, []byte{TypeData, 'z'})
	if _, _, err := r.Open(late); !errors.Is(err, ErrMalformedTransport) {
		t.Fatalf("read after CLOSE: %v", err)
	}
}

func TestSplitTransport(t *testing.T) {
	b := []byte{0, 2, 'a', 'b', 0, 1}
	ct, rest, ok := SplitTransport(b)
	if !ok || string(ct) != "ab" || len(rest) != 2 {
		t.Fatal("split")
	}
	if _, _, ok := SplitTransport(rest); ok {
		t.Fatal("partial message split")
	}
}
