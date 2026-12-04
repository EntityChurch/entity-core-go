package session

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"testing"

	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
)

// seededEphemerals is the known-answer path, and exists only in tests.
// X25519 private keys are used as given (the function clamps). The ML-KEM key
// pair is stdlib ML-KEM.KeyGen_internal(d, z) from the 64-byte seed d ‖ z.
// Encapsulation needs ML-KEM.Encaps_internal(ek, m), which Go 1.25's
// crypto/mlkem does not expose (its derandomized form is internal), so the
// seeded encapsulation is circl's EncapsulateTo with m as the seed — run only
// on a key that has already passed stdlib's §7.2 check (checkedEK).
// TestSeededKEMAgreesWithStdlib shows the two libraries interoperate.
type seededEphemerals struct {
	x       [][]byte // X25519 privates, consumed in order
	mlkemDZ []byte   // d ‖ z
	m       []byte   // encapsulation randomness
}

func (s *seededEphemerals) x25519() (*ecdh.PrivateKey, error) {
	k := s.x[0]
	s.x = s.x[1:]
	return ecdh.X25519().NewPrivateKey(k)
}

func (s *seededEphemerals) mlkemKey() (*mlkem.DecapsulationKey768, error) {
	return mlkem.NewDecapsulationKey768(s.mlkemDZ)
}

func (s *seededEphemerals) encaps(ek *mlkem.EncapsulationKey768) ([]byte, []byte, error) {
	var pk mlkem768.PublicKey
	if err := pk.Unpack(ek.Bytes()); err != nil {
		return nil, nil, err
	}
	ct := make([]byte, mlkem768.CiphertextSize)
	ss := make([]byte, mlkem768.SharedKeySize)
	pk.EncapsulateTo(ct, ss, s.m)
	return ss, ct, nil
}

func rep(b byte, n int) []byte { return bytes.Repeat([]byte{b}, n) }

// TestSeededKEMAgreesWithStdlib: the same d ‖ z gives the same ek in both
// libraries, and stdlib decapsulates circl's seeded ciphertext to circl's
// shared secret — so the seeded path computes what crypto/mlkem would.
func TestSeededKEMAgreesWithStdlib(t *testing.T) {
	dz := append(rep(0x33, 32), rep(0x34, 32)...)
	dk, err := mlkem.NewDecapsulationKey768(dz)
	if err != nil {
		t.Fatal(err)
	}
	cpk, _ := mlkem768.NewKeyFromSeed(dz)
	cek := make([]byte, mlkem768.PublicKeySize)
	cpk.Pack(cek)
	if !bytes.Equal(cek, dk.EncapsulationKey().Bytes()) {
		t.Fatal("stdlib and circl derive different ek from one seed")
	}
	s := &seededEphemerals{m: rep(0x44, 32)}
	ss, ct, err := s.encaps(dk.EncapsulationKey())
	if err != nil {
		t.Fatal(err)
	}
	got, err := dk.Decapsulate(ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, ss) {
		t.Fatal("stdlib decapsulates circl's ciphertext to a different secret")
	}
}
