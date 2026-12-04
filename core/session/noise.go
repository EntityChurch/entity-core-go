// Package session is the core session layer's cryptography (core proposal
// post-0.8.3.25, revision 4, S-1 — the new §4.0): the one suite every peer
// offers, Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256, the flight codec that
// carries it, and the transport messages that follow it.
//
// The proposal's §4.0 is the authority for this suite, not noise_hfs.md: that
// document is revision 1, unofficial, and names no KEM, so the two KEM tokens
// are implemented exactly as §4.0 writes them (see writeM1 / writeM2).
//
// This package is the library only. Nothing here touches a connection, a
// peer or an identity key; the identity proofs over the binding h are S-2's.
package session

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"

	"golang.org/x/crypto/chacha20poly1305"
)

// SuiteName is the one suite revision 4 defines. The spelling is wire: a
// different spelling is a different suite, and its 44 bytes are hashed into h
// (Noise §5.2, a name longer than HASHLEN).
const SuiteName = "Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256"

const (
	hashLen = sha256.Size // 32
	keyLen  = chacha20poly1305.KeySize
	tagLen  = chacha20poly1305.Overhead // 16

	// maxNonce is reserved by Noise (§5.1) for Rekey(); a cipher state never
	// encrypts a message under it.
	maxNonce = math.MaxUint64
)

var (
	// ErrDecrypt is an AEAD tag that did not verify. In a handshake it ends the
	// handshake; on a transport message it ends the session.
	ErrDecrypt = errors.New("session: decryption failed")
	// ErrNonceExhausted is a cipher state whose next nonce is 2^64 − 1. A peer
	// closes the session before that (§4.0 Rekey and replacement).
	ErrNonceExhausted = errors.New("session: nonce exhausted")
)

// CipherState is Noise §5.1's CipherState for ChaChaPoly: a key and an
// implicit 64-bit nonce, the count of messages encrypted (or decrypted) under
// this state, from zero. The nonce continues across Rekey().
type CipherState struct {
	k    [keyLen]byte
	hasK bool
	n    uint64
}

func (c *CipherState) initializeKey(k []byte) {
	copy(c.k[:], k)
	c.hasK = true
	c.n = 0
}

// HasKey reports whether the state holds a key.
func (c *CipherState) HasKey() bool { return c.hasK }

// Nonce is the nonce the next message will use.
func (c *CipherState) Nonce() uint64 { return c.n }

// noiseNonce is ChaChaPoly's 96-bit nonce: 32 bits of zeros, then n
// little-endian (Noise §12.3).
func noiseNonce(n uint64) []byte {
	var nonce [chacha20poly1305.NonceSize]byte
	binary.LittleEndian.PutUint64(nonce[4:], n)
	return nonce[:]
}

func aeadSeal(k *[keyLen]byte, n uint64, ad, plaintext []byte) []byte {
	a, err := chacha20poly1305.New(k[:])
	if err != nil {
		panic(err) // key length is fixed; unreachable
	}
	return a.Seal(nil, noiseNonce(n), plaintext, ad)
}

func aeadOpen(k *[keyLen]byte, n uint64, ad, ciphertext []byte) ([]byte, error) {
	a, err := chacha20poly1305.New(k[:])
	if err != nil {
		panic(err)
	}
	pt, err := a.Open(nil, noiseNonce(n), ciphertext, ad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

// EncryptWithAd encrypts under the next nonce and advances it. With no key it
// returns the plaintext unchanged (Noise §5.1).
func (c *CipherState) EncryptWithAd(ad, plaintext []byte) ([]byte, error) {
	if !c.hasK {
		return append([]byte(nil), plaintext...), nil
	}
	if c.n == maxNonce {
		return nil, ErrNonceExhausted
	}
	ct := aeadSeal(&c.k, c.n, ad, plaintext)
	c.n++
	return ct, nil
}

// DecryptWithAd decrypts under the next nonce and advances it only on
// success. With no key it returns the ciphertext unchanged.
func (c *CipherState) DecryptWithAd(ad, ciphertext []byte) ([]byte, error) {
	if !c.hasK {
		return append([]byte(nil), ciphertext...), nil
	}
	if c.n == maxNonce {
		return nil, ErrNonceExhausted
	}
	pt, err := aeadOpen(&c.k, c.n, ad, ciphertext)
	if err != nil {
		return nil, err
	}
	c.n++
	return pt, nil
}

// Rekey is Noise §11.3's REKEY(k): the first 32 bytes of ENCRYPT(k, 2^64 − 1,
// zerolen, 32 zero bytes). The nonce is unchanged — it continues across a
// rekey, as §4.0 requires.
func (c *CipherState) Rekey() {
	var zeros [keyLen]byte
	out := aeadSeal(&c.k, maxNonce, nil, zeros[:])
	copy(c.k[:], out[:keyLen])
}

// symmetricState is Noise §5.2's SymmetricState over SHA-256.
type symmetricState struct {
	cs CipherState
	ck [hashLen]byte
	h  [hashLen]byte
}

func newSymmetricState(protocolName string) *symmetricState {
	s := &symmetricState{}
	if len(protocolName) <= hashLen {
		copy(s.h[:], protocolName)
	} else {
		s.h = sha256.Sum256([]byte(protocolName))
	}
	s.ck = s.h
	return s
}

func (s *symmetricState) mixHash(data []byte) {
	hh := sha256.New()
	hh.Write(s.h[:])
	hh.Write(data)
	hh.Sum(s.h[:0])
}

func (s *symmetricState) mixKey(ikm []byte) {
	ck, tempK := hkdf2(s.ck[:], ikm)
	s.ck = ck
	s.cs.initializeKey(tempK[:])
}

func (s *symmetricState) encryptAndHash(plaintext []byte) ([]byte, error) {
	ct, err := s.cs.EncryptWithAd(s.h[:], plaintext)
	if err != nil {
		return nil, err
	}
	s.mixHash(ct)
	return ct, nil
}

func (s *symmetricState) decryptAndHash(ciphertext []byte) ([]byte, error) {
	pt, err := s.cs.DecryptWithAd(s.h[:], ciphertext)
	if err != nil {
		return nil, err
	}
	s.mixHash(ciphertext)
	return pt, nil
}

// split returns the two transport cipher states: the first carries
// initiator → responder (k1), the second responder → initiator (k2).
func (s *symmetricState) split() (c1, c2 *CipherState) {
	k1, k2 := hkdf2(s.ck[:], nil)
	c1, c2 = &CipherState{}, &CipherState{}
	c1.initializeKey(k1[:])
	c2.initializeKey(k2[:])
	return c1, c2
}

func hmacSHA256(key []byte, data ...[]byte) [hashLen]byte {
	m := hmac.New(sha256.New, key)
	for _, d := range data {
		m.Write(d)
	}
	var out [hashLen]byte
	m.Sum(out[:0])
	return out
}

// hkdf2 is Noise §4.3's HKDF with two outputs.
func hkdf2(chainingKey, ikm []byte) (o1, o2 [hashLen]byte) {
	tempKey := hmacSHA256(chainingKey, ikm)
	o1 = hmacSHA256(tempKey[:], []byte{0x01})
	o2 = hmacSHA256(tempKey[:], o1[:], []byte{0x02})
	return o1, o2
}
