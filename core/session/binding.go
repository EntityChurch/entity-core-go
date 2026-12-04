package session

import "io"

// A channel binding protects and delimits transport messages; layer S (Sender,
// Receiver, Conn) owns what is inside them: the plaintext type ‖ body, DATA and
// CLOSE, and the close rules (channel proposal §3, C-5). A binding never reads
// the type or the body, and it authenticates no identity.

// Protector is one sending direction of an established channel.
type Protector interface {
	// MaxPlaintext is the most type ‖ body one transport message may carry.
	MaxPlaintext() int
	// Protect returns the whole wire form of one transport message carrying
	// pt, delimiter included. Messages are protected in the order written.
	Protect(pt []byte) ([]byte, error)
}

// Unprotector is one receiving direction of an established channel.
type Unprotector interface {
	// ReadMessage reads one whole transport message from r, delimiter
	// removed, still protected.
	ReadMessage(r io.Reader) ([]byte, error)
	// Unprotect returns the plaintext of one message ReadMessage returned.
	// Any error ends the session.
	Unprotect(msg []byte) ([]byte, error)
}

// Channel is an established secure channel: what a binding hands layer S and
// layer A once its exchange is done.
type Channel struct {
	// Name is the binding's registered name ("ecs"), which a connection is
	// named by (§4.3) and the session proof carries.
	Name string
	// Value is the binding value (C-0; C-3 on a secure binding): the only
	// channel value layer A reads.
	Value [32]byte
	// Suite is the binding's own negotiated suite, as system/connection
	// records it (§4.3): ecs's suite name, tls13's cipher suite and group,
	// empty for plain, which has none.
	Suite string
	Send  Protector
	Recv  Unprotector
}

// Secure reports whether the binding named name is a secure binding: one that
// provides C-1 to C-4 (channel DRAFT 3 §3). ecs and tls13 are; plain is not.
// A name this package does not register is not secure — the carried-request
// rule then asks every request on it to protect itself, which fails closed.
func Secure(name string) bool {
	switch name {
	case ChannelECS, ChannelTLS13:
		return true
	default:
		return false
	}
}
