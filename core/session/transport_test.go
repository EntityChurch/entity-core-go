package session

import (
	"bytes"
	"errors"
	"testing"
	"time"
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

// TestRekeyBothDirections: a signalled REKEY in each direction keeps the two
// ends in step, and the nonce continues across it.
func TestRekeyBothDirections(t *testing.T) {
	is, rs := sessions(t)
	pairs := []struct {
		s *Sender
		r *Receiver
	}{{NewSender(is.Send), NewReceiver(rs.Recv)}, {NewSender(rs.Send), NewReceiver(is.Recv)}}
	for d, p := range pairs {
		for round := range 3 {
			ts, err := p.s.Seal(TypeData, []byte{byte(round)}, round)
			if err != nil {
				t.Fatal(err)
			}
			if typ, body, err := open1(t, p.r, ts[0]); err != nil || typ != TypeData || !bytes.Equal(body, []byte{byte(round)}) {
				t.Fatalf("dir %d round %d: %d %x %v", d, round, typ, body, err)
			}
			n := p.s.cs.Nonce()
			rk, err := p.s.Rekey()
			if err != nil {
				t.Fatal(err)
			}
			if typ, _, err := open1(t, p.r, rk); err != nil || typ != TypeRekey {
				t.Fatalf("REKEY: %d %v", typ, err)
			}
			if p.s.cs.Nonce() != n+1 || p.r.cs.Nonce() != n+1 {
				t.Fatal("nonce did not continue across the rekey")
			}
		}
	}
}

// TestRekeyMissed: a receiver that did not apply the REKEY cannot read the
// next message — so a sender that rekeyed silently would break the session.
func TestRekeyMissed(t *testing.T) {
	is, rs := sessions(t)
	s, r := NewSender(is.Send), NewReceiver(rs.Recv)
	is.Send.Rekey() // silent: no REKEY message
	is.Send.n++
	rs.Recv.n++
	ts, _ := s.Seal(TypeData, []byte("x"), 0)
	if _, _, err := open1(t, r, ts[0]); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("read across an unsignalled rekey: %v", err)
	}
}

// TestRekeyByCount: the sender sends REKEY before its key has protected
// 2^16 messages — the REKEY is at most the 2^16-th.
func TestRekeyByCount(t *testing.T) {
	is, rs := sessions(t)
	s, r := NewSender(is.Send), NewReceiver(rs.Recv)
	s.used = RekeyMessages - 2
	s.firstUse = time.Now()
	is.Send.n, rs.Recv.n = RekeyMessages-2, RekeyMessages-2
	ts, err := s.Seal(TypeData, []byte("y"), 0)
	if err != nil || len(ts) != 1 {
		t.Fatalf("message 2^16−1 should go under the old key: %d %v", len(ts), err)
	}
	more, err := s.Seal(TypeData, []byte("z"), 0)
	if err != nil || len(more) != 2 {
		t.Fatalf("no REKEY before the 2^16-th message: %d %v", len(more), err)
	}
	if is.Send.Nonce() != RekeyMessages+1 {
		t.Fatalf("nonce %d", is.Send.Nonce())
	}
	want := []byte{TypeData, TypeRekey, TypeData}
	for k, x := range append(ts, more...) {
		if typ, _, err := open1(t, r, x); err != nil || typ != want[k] {
			t.Fatalf("message %d: type %d, %v", k, typ, err)
		}
	}
}

// TestRekeyByAge: a key first used ten minutes ago is not used again; the
// sender rekeys before it reaches the bound.
func TestRekeyByAge(t *testing.T) {
	is, rs := sessions(t)
	now := time.Unix(1_000_000, 0)
	s, r := NewSender(is.Send), NewReceiver(rs.Recv)
	s.Now = func() time.Time { return now }
	ts, _ := s.Seal(TypeData, []byte("a"), 0)
	open1(t, r, ts[0])
	now = now.Add(RekeyAge - time.Minute - time.Second)
	if ts, _ = s.Seal(TypeData, []byte("b"), 0); len(ts) != 1 {
		t.Fatal("rekeyed early")
	}
	open1(t, r, ts[0])
	now = now.Add(2 * time.Second)
	ts, _ = s.Seal(TypeData, []byte("c"), 0)
	if len(ts) != 2 {
		t.Fatal("no REKEY before the key's tenth minute")
	}
	for _, x := range ts {
		if _, _, err := open1(t, r, x); err != nil {
			t.Fatal(err)
		}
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
		{"all-zero plaintext", []byte{0, 0, 0}, nil, ErrMalformedTransport},
		{"unknown type", []byte{'a', 0x04}, nil, ErrMalformedTransport},
		{"CLOSE with a body", []byte{'a', TypeClose}, nil, ErrMalformedTransport},
		{"REKEY with a body", []byte{'a', TypeRekey}, nil, ErrMalformedTransport},
		{"ciphertext of 16 bytes", nil, make([]byte, 16), ErrMalformedTransport},
		{"ciphertext over 65,535", nil, make([]byte, MaxCiphertext+1), ErrMalformedTransport},
		{"a flipped tag", nil, nil, ErrDecrypt},
	} {
		t.Run(c.name, func(t *testing.T) {
			is, rs := sessions(t)
			r := NewReceiver(rs.Recv)
			ct := c.raw
			if c.pt != nil {
				ct = seal(is.Send, c.pt)
			}
			if c.pt == nil && c.raw == nil {
				ct = seal(is.Send, []byte{'a', TypeData})
				ct[len(ct)-1] ^= 1
			}
			if _, _, err := r.Open(ct); !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
}

// TestPaddingAndClose: padding is stripped; nothing may follow a CLOSE in
// its direction, at either end.
func TestPaddingAndClose(t *testing.T) {
	is, rs := sessions(t)
	s, r := NewSender(is.Send), NewReceiver(rs.Recv)
	ts, _ := s.Seal(TypeData, []byte{'x', 0, 0}, 40) // a body may end in zeros
	if _, body, err := open1(t, r, ts[0]); err != nil || !bytes.Equal(body, []byte{'x', 0, 0}) {
		t.Fatalf("padding: %x %v", body, err)
	}
	if _, err := s.Seal(TypeData, nil, MaxPlaintext); !errors.Is(err, ErrMalformedTransport) {
		t.Fatalf("oversized plaintext sealed: %v", err)
	}
	ts, _ = s.Seal(TypeClose, nil, 0)
	if typ, _, err := open1(t, r, ts[0]); err != nil || typ != TypeClose || !r.Closed() {
		t.Fatalf("CLOSE: %v", err)
	}
	if _, err := s.Seal(TypeData, []byte("late"), 0); !errors.Is(err, ErrClosed) {
		t.Fatalf("sent after CLOSE: %v", err)
	}
	late, _ := is.Send.EncryptWithAd(nil, []byte{'z', TypeData})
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
