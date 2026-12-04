package session

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
)

// PrologueLabel begins every session's prologue: P = PrologueLabel ‖ offer,
// and after a retry P′ = P ‖ k (§4.0).
const PrologueLabel = "entity-core-session/1"

// Message lengths, exact (§4.0 Lengths).
const (
	M1Len = x25519Len + mlkem.EncapsulationKeySize768             // 1,216: e 32 · ek 1,184 · empty payload 0
	M2Len = x25519Len + mlkem.CiphertextSize768 + tagLen + tagLen // 1,152: e 32 · ct 1,088 + tag 16 · empty payload's tag 16

	x25519Len = 32
)

var (
	// ErrHandshake is a handshake that must be aborted: a wrong length, a
	// tag that did not verify, an all-zero X25519 output. The aborting side
	// sends nothing further.
	ErrHandshake = errors.New("session: handshake failed")
	// ErrEncapsulationKey is an ML-KEM encapsulation key that fails FIPS 203
	// §7.2's check (length or modulus). The responder closes with no byte.
	ErrEncapsulationKey = errors.New("session: encapsulation key check failed")
	// ErrStateUsed is a handshake state asked to do a step twice or out of
	// order. Ephemerals are single-use: a state is never rewound or reused.
	ErrStateUsed = errors.New("session: handshake state already used")
)

// Session is what a completed handshake leaves at one end: the binding h
// (the final handshake hash, the session's only channel-binding value) and
// the two transport cipher states, oriented for this end.
type Session struct {
	// Binding is h. It is public: it authenticates only on its own session.
	Binding [32]byte
	// Send encrypts what this end sends; Recv decrypts what it receives.
	Send, Recv *CipherState
}

// ephemerals supplies one handshake's fresh key material. Production uses
// crypto/rand through the stdlib. Seeded inputs exist only for known-answer
// vectors and are installed by this package's tests; nothing exported can
// select them.
type ephemerals interface {
	x25519() (*ecdh.PrivateKey, error)
	mlkemKey() (*mlkem.DecapsulationKey768, error)
	// encaps runs ML-KEM.Encaps on a key that has ALREADY passed the §7.2
	// check (checkedEK). It returns (ss, ct).
	encaps(ek *mlkem.EncapsulationKey768) (ss, ct []byte, err error)
}

type randomEphemerals struct{}

func (randomEphemerals) x25519() (*ecdh.PrivateKey, error) {
	return ecdh.X25519().GenerateKey(rand.Reader)
}

func (randomEphemerals) mlkemKey() (*mlkem.DecapsulationKey768, error) {
	return mlkem.GenerateKey768()
}

func (randomEphemerals) encaps(ek *mlkem.EncapsulationKey768) ([]byte, []byte, error) {
	ss, ct := ek.Encapsulate()
	return ss, ct, nil
}

// checkedEK applies FIPS 203 §7.2's encapsulation-key check: the length, and
// the modulus check ByteEncode₁₂(ByteDecode₁₂(ek)) = ek. crypto/mlkem's
// NewEncapsulationKey768 performs both: it refuses any length but 1,184, and
// its decoder (polyByteDecode, called from parseEK) refuses a coefficient
// ≥ q — which is exactly the encode/decode round-trip test.
// TestEncapsulationKeyCheck drives both arms.
func checkedEK(ek []byte) (*mlkem.EncapsulationKey768, error) {
	k, err := mlkem.NewEncapsulationKey768(ek)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEncapsulationKey, err)
	}
	return k, nil
}

func prologue(offer []byte, retry int) []byte {
	p := make([]byte, 0, len(PrologueLabel)+len(offer)+1)
	p = append(p, PrologueLabel...)
	p = append(p, offer...)
	if retry > 0 {
		p = append(p, byte(retry))
	}
	return p
}

func dh(priv *ecdh.PrivateKey, pub []byte) ([]byte, error) {
	pk, err := ecdh.X25519().NewPublicKey(pub)
	if err != nil {
		return nil, ErrHandshake
	}
	out, err := priv.ECDH(pk)
	if err != nil {
		// crypto/ecdh refuses a low-order point (an all-zero output).
		return nil, ErrHandshake
	}
	var zero [x25519Len]byte
	if subtle.ConstantTimeCompare(out, zero[:]) == 1 {
		return nil, ErrHandshake
	}
	return out, nil
}

// Initiator is one initiator handshake, under one offer and one prologue.
// It is used once.
type Initiator struct {
	ss       *symmetricState
	src      ephemerals
	e        *ecdh.PrivateKey
	dk       *mlkem.DecapsulationKey768
	step     int
	hAfterM1 [32]byte
}

// NewInitiator begins an initiator handshake for offer (the bytes exactly as
// sent). retry is 0 for the first handshake, or the k of a retry the
// responder sent, in which case the prologue is P ‖ k; the caller passes the
// same offer and a NEW Initiator, so the ephemeral is fresh.
func NewInitiator(offer []byte, retry int) (*Initiator, error) {
	return newInitiator(offer, retry, randomEphemerals{})
}

func newInitiator(offer []byte, retry int, src ephemerals) (*Initiator, error) {
	if retry < 0 || retry > maxRetryIndex {
		return nil, fmt.Errorf("%w: retry index %d", ErrMalformedFlight, retry)
	}
	ss := newSymmetricState(SuiteName)
	ss.mixHash(prologue(offer, retry))
	return &Initiator{ss: ss, src: src}, nil
}

// WriteM1 produces M1 (-> e, e1, then the empty payload): exactly 1,216
// bytes, without the 2-byte flight length.
func (i *Initiator) WriteM1() ([]byte, error) {
	if i.step != 0 {
		return nil, ErrStateUsed
	}
	i.step = 1
	var err error
	if i.e, err = i.src.x25519(); err != nil {
		return nil, err
	}
	if i.dk, err = i.src.mlkemKey(); err != nil {
		return nil, err
	}
	msg := make([]byte, 0, M1Len)
	// e
	epub := i.e.PublicKey().Bytes()
	msg = append(msg, epub...)
	i.ss.mixHash(epub)
	// e1: EncryptAndHash(ek). No key exists yet, so ek crosses in the clear
	// and enters h.
	c, err := i.ss.encryptAndHash(i.dk.EncapsulationKey().Bytes())
	if err != nil {
		return nil, err
	}
	msg = append(msg, c...)
	// The payload, empty, still runs EncryptAndHash, so it still moves h.
	c, err = i.ss.encryptAndHash(nil)
	if err != nil {
		return nil, err
	}
	msg = append(msg, c...)
	if len(msg) != M1Len {
		return nil, fmt.Errorf("%w: built M1 of %d bytes", ErrHandshake, len(msg))
	}
	i.hAfterM1 = i.ss.h
	return msg, nil
}

// HAfterM1 is h once M1 has been written (a vector field).
func (i *Initiator) HAfterM1() [32]byte { return i.hAfterM1 }

// ReadM2 processes ALL of M2 (<- e, ee, ekem1, then the empty payload) and
// aborts on any failure. An altered offer or retry is detected here, at
// ekem1's tag, because the prologue is in h and h is the associated data of
// both of M2's tags.
func (i *Initiator) ReadM2(m2 []byte) (*Session, error) {
	if i.step != 1 {
		return nil, ErrStateUsed
	}
	i.step = 2
	if len(m2) != M2Len {
		return nil, fmt.Errorf("%w: M2 is %d bytes, want %d", ErrHandshake, len(m2), M2Len)
	}
	re, rest := m2[:x25519Len], m2[x25519Len:]
	// e
	i.ss.mixHash(re)
	// ee
	shared, err := dh(i.e, re)
	if err != nil {
		return nil, err
	}
	i.ss.mixKey(shared)
	// ekem1: DecryptAndHash(ct ‖ tag), then Decaps, then MixKey(ss).
	ctLen := mlkem.CiphertextSize768 + tagLen
	ct, err := i.ss.decryptAndHash(rest[:ctLen])
	if err != nil {
		return nil, fmt.Errorf("%w: ekem1: %v", ErrHandshake, err)
	}
	ss, err := i.dk.Decapsulate(ct)
	if err != nil {
		return nil, fmt.Errorf("%w: decapsulate: %v", ErrHandshake, err)
	}
	i.ss.mixKey(ss)
	// payload: empty, one tag.
	pl, err := i.ss.decryptAndHash(rest[ctLen:])
	if err != nil {
		return nil, fmt.Errorf("%w: payload: %v", ErrHandshake, err)
	}
	if len(pl) != 0 {
		return nil, fmt.Errorf("%w: non-empty handshake payload", ErrHandshake)
	}
	c1, c2 := i.ss.split()
	return &Session{Binding: i.ss.h, Send: c1, Recv: c2}, nil
}

// Responder is one responder handshake. It is used once.
type Responder struct {
	ss   *symmetricState
	src  ephemerals
	re   []byte
	ek   []byte
	step int
}

// NewResponder begins a responder handshake for offer as received. retry is
// the k the responder sent (0 when it continued under offer[0]).
func NewResponder(offer []byte, retry int) (*Responder, error) {
	return newResponder(offer, retry, randomEphemerals{})
}

func newResponder(offer []byte, retry int, src ephemerals) (*Responder, error) {
	if retry < 0 || retry > maxRetryIndex {
		return nil, fmt.Errorf("%w: retry index %d", ErrMalformedFlight, retry)
	}
	ss := newSymmetricState(SuiteName)
	ss.mixHash(prologue(offer, retry))
	return &Responder{ss: ss, src: src}, nil
}

// ReadM1 processes M1. A wrong length is a malformed flight 1 (close with
// no byte).
func (r *Responder) ReadM1(m1 []byte) error {
	if r.step != 0 {
		return ErrStateUsed
	}
	r.step = 1
	if len(m1) != M1Len {
		return fmt.Errorf("%w: M1 is %d bytes, want %d", ErrMalformedFlight, len(m1), M1Len)
	}
	r.re = bytes.Clone(m1[:x25519Len])
	r.ss.mixHash(r.re)
	ek, err := r.ss.decryptAndHash(m1[x25519Len:])
	if err != nil {
		return err
	}
	r.ek = ek
	if _, err := r.ss.decryptAndHash(nil); err != nil { // the empty payload
		return err
	}
	return nil
}

// WriteM2 produces M2 (<- e, ee, ekem1, then the empty payload): exactly
// 1,152 bytes. It applies the §7.2 check to the received ek first; on
// failure the responder closes with no byte (ErrEncapsulationKey).
func (r *Responder) WriteM2() ([]byte, *Session, error) {
	if r.step != 1 {
		return nil, nil, ErrStateUsed
	}
	r.step = 2
	msg := make([]byte, 0, M2Len)
	e, err := r.src.x25519()
	if err != nil {
		return nil, nil, err
	}
	// e
	epub := e.PublicKey().Bytes()
	msg = append(msg, epub...)
	r.ss.mixHash(epub)
	// ee
	shared, err := dh(e, r.re)
	if err != nil {
		return nil, nil, err
	}
	r.ss.mixKey(shared)
	// ekem1: check ek; Encaps; EncryptAndHash(ct), THEN MixKey(ss).
	ek, err := checkedEK(r.ek)
	if err != nil {
		return nil, nil, err
	}
	ss, ct, err := r.src.encaps(ek)
	if err != nil {
		return nil, nil, err
	}
	c, err := r.ss.encryptAndHash(ct)
	if err != nil {
		return nil, nil, err
	}
	msg = append(msg, c...)
	r.ss.mixKey(ss)
	// payload: empty, one tag.
	c, err = r.ss.encryptAndHash(nil)
	if err != nil {
		return nil, nil, err
	}
	msg = append(msg, c...)
	if len(msg) != M2Len {
		return nil, nil, fmt.Errorf("%w: built M2 of %d bytes", ErrHandshake, len(msg))
	}
	c1, c2 := r.ss.split()
	return msg, &Session{Binding: r.ss.h, Send: c2, Recv: c1}, nil
}
