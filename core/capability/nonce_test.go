package capability

import (
	"bytes"
	"testing"
)

// TestNewNonceIsFreshAndSized: -K §3.4 — 16 bytes, and two draws differ.
func TestNewNonceIsFreshAndSized(t *testing.T) {
	a, b := NewNonce(), NewNonce()
	if len(a) != NonceSize || len(b) != NonceSize {
		t.Fatalf("nonce lengths %d, %d; want %d", len(a), len(b), NonceSize)
	}
	if bytes.Equal(a, b) {
		t.Fatal("two draws returned the same nonce")
	}
}

// constReader always reads the same byte.
type constReader byte

func (c constReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(c)
	}
	return len(p), nil
}

func TestSetNonceSourceRestores(t *testing.T) {
	restore := SetNonceSource(constReader(7))
	if got := NewNonce(); !bytes.Equal(got, bytes.Repeat([]byte{7}, NonceSize)) {
		t.Fatalf("seam not used: %x", got)
	}
	restore()
	if bytes.Equal(NewNonce(), bytes.Repeat([]byte{7}, NonceSize)) {
		t.Fatal("restore did not put the random source back")
	}
}
