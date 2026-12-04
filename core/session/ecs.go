package session

import (
	"encoding/binary"
	"fmt"
	"io"
)

// ChannelECS is the ecs binding's registered name.
const ChannelECS = "ecs"

// The ecs binding protects a transport message as T = len16 ‖ ciphertext, the
// ciphertext sealed with empty associated data under the direction's nonce.
const (
	// ECSMaxCiphertext is the most a 2-byte length can declare, tag included.
	ECSMaxCiphertext = 65535
	// ECSMaxPlaintext is type ‖ body at most.
	ECSMaxPlaintext = ECSMaxCiphertext - tagLen // 65,519
	// ecsMinCiphertext is one type byte and the tag; shorter is malformed.
	ecsMinCiphertext = 1 + tagLen // 17
)

// Channel returns the session as an established ecs channel.
func (s *Session) Channel() Channel {
	return Channel{Name: ChannelECS, Value: s.Binding, Suite: SuiteName, Send: ecsSend{s.Send}, Recv: ecsRecv{s.Recv}}
}

type ecsSend struct{ cs *CipherState }

func (ecsSend) MaxPlaintext() int { return ECSMaxPlaintext }

func (e ecsSend) Protect(pt []byte) ([]byte, error) {
	if len(pt) > ECSMaxPlaintext {
		return nil, fmt.Errorf("%w: plaintext of %d bytes (max %d)", ErrMalformedTransport, len(pt), ECSMaxPlaintext)
	}
	ct, err := e.cs.EncryptWithAd(nil, pt)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 2, 2+len(ct))
	binary.BigEndian.PutUint16(out, uint16(len(ct)))
	return append(out, ct...), nil
}

type ecsRecv struct{ cs *CipherState }

func (ecsRecv) ReadMessage(r io.Reader) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	ct := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(r, ct); err != nil {
		return nil, err
	}
	return ct, nil
}

func (e ecsRecv) Unprotect(ct []byte) ([]byte, error) {
	if len(ct) < ecsMinCiphertext {
		return nil, fmt.Errorf("%w: ciphertext of %d bytes (min %d)", ErrMalformedTransport, len(ct), ecsMinCiphertext)
	}
	if len(ct) > ECSMaxCiphertext {
		return nil, fmt.Errorf("%w: ciphertext of %d bytes (max %d)", ErrMalformedTransport, len(ct), ECSMaxCiphertext)
	}
	return e.cs.DecryptWithAd(nil, ct)
}

// SplitTransport splits one ecs T = len16 ‖ ciphertext off the front of b. It
// returns ok=false when b holds less than a whole message.
func SplitTransport(b []byte) (ciphertext, rest []byte, ok bool) {
	if len(b) < 2 {
		return nil, b, false
	}
	n := int(binary.BigEndian.Uint16(b))
	if len(b) < 2+n {
		return nil, b, false
	}
	return b[2 : 2+n], b[2+n:], true
}
