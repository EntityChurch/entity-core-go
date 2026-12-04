package capability

import (
	"crypto/rand"
	"io"
	"sync"
)

// NonceSize is core -K §3.4's nonce length: 16 bytes.
const NonceSize = 16

// nonceSource is where NewNonce reads. A test may replace it (a fixed reader
// to reproduce bytes, a failing one); peer code never does.
var (
	nonceMu     sync.Mutex
	nonceSource io.Reader = rand.Reader
)

// SetNonceSource replaces NewNonce's source until restore is called. For
// tests only: a constant reader reproduces a token's bytes, which is how a
// test drives the re-mint paths a fresh nonce makes unreachable.
func SetNonceSource(r io.Reader) (restore func()) {
	nonceMu.Lock()
	prev := nonceSource
	nonceSource = r
	nonceMu.Unlock()
	return func() {
		nonceMu.Lock()
		nonceSource = prev
		nonceMu.Unlock()
	}
}

// NewNonce returns a fresh -K §3.4 nonce for a token this peer mints at
// runtime (Amendment 2: every root the peer mints at runtime carries one; go
// sets it on every runtime mint, roots and links, so a link of a nonce-less
// configured root is distinct too). The minter chooses it, never the request
// (Amendment 3). A source that cannot supply 16 bytes is a fault the peer
// cannot mint through: it panics rather than mint a token without identity.
func NewNonce() []byte {
	b := make([]byte, NonceSize)
	nonceMu.Lock()
	_, err := io.ReadFull(nonceSource, b)
	nonceMu.Unlock()
	if err != nil {
		panic("capability: nonce source failed: " + err.Error())
	}
	return b
}
