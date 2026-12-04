package session

import (
	"bytes"
	"crypto/mlkem"
	"errors"
	"strings"
	"testing"
)

func oneSuiteOffer(t *testing.T) []byte {
	t.Helper()
	o, err := EncodeOffer([]string{SuiteName})
	if err != nil {
		t.Fatal(err)
	}
	return o
}

// TestHandshakeRandom: the production path completes, both ends agree, and
// two handshakes never share an ephemeral (single-use).
func TestHandshakeRandom(t *testing.T) {
	offer := oneSuiteOffer(t)
	var prevM1 []byte
	for range 2 {
		i, _ := NewInitiator(offer, 0)
		r, _ := NewResponder(offer, 0)
		m1, err := i.WriteM1()
		if err != nil {
			t.Fatal(err)
		}
		if err := r.ReadM1(m1); err != nil {
			t.Fatal(err)
		}
		m2, rs, err := r.WriteM2()
		if err != nil {
			t.Fatal(err)
		}
		is, err := i.ReadM2(m2)
		if err != nil {
			t.Fatal(err)
		}
		if is.Binding != rs.Binding || is.Send.k != rs.Recv.k || is.Recv.k != rs.Send.k {
			t.Fatal("ends disagree")
		}
		if prevM1 != nil && (bytes.Equal(m1[:32], prevM1[:32]) || bytes.Equal(m1[32:], prevM1[32:])) {
			t.Fatal("an ephemeral was reused across handshakes")
		}
		prevM1 = m1
	}
}

func seededPair(t *testing.T, iOffer, rOffer []byte, iRetry, rRetry int) (*Initiator, *Responder) {
	t.Helper()
	_, ie, re := vectorInputs()
	i, err := newInitiator(iOffer, iRetry, ie)
	if err != nil {
		t.Fatal(err)
	}
	r, err := newResponder(rOffer, rRetry, re)
	if err != nil {
		t.Fatal(err)
	}
	return i, r
}

func seededM1M2(t *testing.T, i *Initiator, r *Responder) []byte {
	t.Helper()
	m1, err := i.WriteM1()
	if err != nil {
		t.Fatal(err)
	}
	if err := r.ReadM1(m1); err != nil {
		t.Fatal(err)
	}
	m2, _, err := r.WriteM2()
	if err != nil {
		t.Fatal(err)
	}
	return m2
}

// TestM2Tamper: the initiator processes all of M2 and aborts on a change
// anywhere in it — including the empty payload's tag alone (the class where
// only that tag is tampered with).
func TestM2Tamper(t *testing.T) {
	offer := oneSuiteOffer(t)
	for _, c := range []struct {
		name string
		at   int
	}{
		{"e", 0},
		{"ekem1 ciphertext, first byte", 32},
		{"ekem1 tag, last byte", 32 + mlkem.CiphertextSize768 + tagLen - 1},
		{"empty payload's tag only, first byte", M2Len - tagLen},
		{"empty payload's tag only, last byte", M2Len - 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			i, r := seededPair(t, offer, offer, 0, 0)
			m2 := seededM1M2(t, i, r)
			m2[c.at] ^= 0x01
			if _, err := i.ReadM2(m2); !errors.Is(err, ErrHandshake) {
				t.Fatalf("tampered M2 at %d accepted: %v", c.at, err)
			}
		})
	}
}

// TestPrologueBinding: a prologue that differs at the two ends — an altered
// offer, or a retry one side did not see — is detected by the initiator at
// M2's FIRST tag (ekem1's), because h is its associated data.
func TestPrologueBinding(t *testing.T) {
	offer := oneSuiteOffer(t)
	altered, err := EncodeOffer([]string{SuiteName, "Noise_NN_25519_ChaChaPoly_SHA256"})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name           string
		rOffer         []byte
		iRetry, rRetry int
	}{
		{"the offer altered on the path", altered, 0, 0},
		{"the responder ran a retry the initiator did not", offer, 0, 1},
		{"the initiator ran a retry the responder did not", offer, 1, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			i, r := seededPair(t, offer, c.rOffer, c.iRetry, c.rRetry)
			m2 := seededM1M2(t, i, r)
			_, err := i.ReadM2(m2)
			if !errors.Is(err, ErrHandshake) || !strings.Contains(err.Error(), "ekem1") {
				t.Fatalf("differing prologue not detected at ekem1's tag: %v", err)
			}
		})
	}
}

func TestMessageLengths(t *testing.T) {
	if M1Len != 1216 || M2Len != 1152 {
		t.Fatalf("M1Len %d, M2Len %d", M1Len, M2Len)
	}
	offer := oneSuiteOffer(t)
	for _, d := range []int{-1, 1} {
		i, r := seededPair(t, offer, offer, 0, 0)
		m1, _ := i.WriteM1()
		bad := m1[:len(m1)-1]
		if d > 0 {
			bad = append(bytes.Clone(m1), 0)
		}
		if err := r.ReadM1(bad); !errors.Is(err, ErrMalformedFlight) {
			t.Fatalf("M1 of %d bytes accepted: %v", len(bad), err)
		}

		i, r = seededPair(t, offer, offer, 0, 0)
		m2 := seededM1M2(t, i, r)
		bad = m2[:len(m2)-1]
		if d > 0 {
			bad = append(bytes.Clone(m2), 0)
		}
		if _, err := i.ReadM2(bad); !errors.Is(err, ErrHandshake) {
			t.Fatalf("M2 of %d bytes accepted: %v", len(bad), err)
		}
	}
}

// TestEncapsulationKeyCheck: FIPS 203 §7.2 — a coefficient equal to q (3329)
// fails the modulus check, and the responder refuses before it encapsulates.
func TestEncapsulationKeyCheck(t *testing.T) {
	offer := oneSuiteOffer(t)
	i, r := seededPair(t, offer, offer, 0, 0)
	m1, _ := i.WriteM1()
	// ek's first 12-bit coefficient (bytes 0–1 of ek, little-endian low 12
	// bits) set to 0xD01 = q, the rest unchanged.
	ek := m1[32:]
	ek[0] = 0x01
	ek[1] = (ek[1] & 0xF0) | 0x0D
	if err := r.ReadM1(m1); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.WriteM2(); !errors.Is(err, ErrEncapsulationKey) {
		t.Fatalf("ek with a coefficient = q accepted: %v", err)
	}
	if _, err := checkedEK(make([]byte, mlkem.EncapsulationKeySize768-1)); !errors.Is(err, ErrEncapsulationKey) {
		t.Fatalf("short ek accepted: %v", err)
	}
	good := oneEK(t)
	if _, err := checkedEK(good); err != nil {
		t.Fatalf("a valid ek refused: %v", err)
	}
}

func oneEK(t *testing.T) []byte {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	return dk.EncapsulationKey().Bytes()
}

// TestZeroX25519: an initiator ephemeral at a low-order point (all zeros)
// gives an all-zero X25519 output; the responder aborts.
func TestZeroX25519(t *testing.T) {
	offer := oneSuiteOffer(t)
	i, r := seededPair(t, offer, offer, 0, 0)
	m1, _ := i.WriteM1()
	copy(m1[:32], make([]byte, 32))
	if err := r.ReadM1(m1); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.WriteM2(); !errors.Is(err, ErrHandshake) {
		t.Fatalf("all-zero X25519 output accepted: %v", err)
	}
}

func TestStateSingleUse(t *testing.T) {
	offer := oneSuiteOffer(t)
	i, r := seededPair(t, offer, offer, 0, 0)
	if _, _, err := r.WriteM2(); !errors.Is(err, ErrStateUsed) {
		t.Fatalf("M2 before M1: %v", err)
	}
	if _, err := i.ReadM2(make([]byte, M2Len)); !errors.Is(err, ErrStateUsed) {
		t.Fatalf("M2 read before M1 written: %v", err)
	}
	i, _ = seededPair(t, offer, offer, 0, 0)
	if _, err := i.WriteM1(); err != nil {
		t.Fatal(err)
	}
	if _, err := i.WriteM1(); !errors.Is(err, ErrStateUsed) {
		t.Fatalf("second WriteM1: %v", err)
	}
}

// TestProtocolNameHashed: the 44-byte name is hashed into h, never padded or
// truncated (Noise §5.2).
func TestProtocolNameHashed(t *testing.T) {
	if len(SuiteName) != 44 {
		t.Fatalf("suite name is %d bytes", len(SuiteName))
	}
	s := newSymmetricState(SuiteName)
	if bytes.Equal(s.h[:], []byte(SuiteName)[:32]) {
		t.Fatal("name truncated, not hashed")
	}
}
