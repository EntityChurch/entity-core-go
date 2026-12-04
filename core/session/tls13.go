package session

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"net"
	"sync"
	"time"
)

// ChannelTLS13 is the tls13 binding's registered name (channel DRAFT 3
// §4.2): TLS 1.3 over an ordered byte stream, constrained so that it
// satisfies C-0 to C-5. It is a secure binding.
const ChannelTLS13 = "tls13"

const (
	// TLS13ALPN is required at both ends; absent or different ends the
	// connection, so a TLS endpoint serving another protocol is never
	// confused with this one.
	TLS13ALPN = "entity-core/1"
	// TLS13ExporterLabel is RFC 9266's channel-binding exporter label. The
	// binding value is that exporter, empty context, 32 bytes (§4.2a: the
	// exporter and only the exporter).
	TLS13ExporterLabel = "EXPORTER-Channel-Binding"
	// TLS13Group is the one key exchange group offered and accepted (C-1:
	// P-2 claims confidentiality against a future quantum adversary).
	TLS13Group = tls.X25519MLKEM768

	tlsHandshakeRecord = 0x16
)

// ErrTLS13Constraint is a completed TLS handshake that broke a §4.2
// constraint (version, group, ALPN, resumption): the connection is ended.
var ErrTLS13Constraint = errors.New("session: tls13 constraint")

// tls13Base is the configuration both ends share. Early data (0-RTT) is
// refused by construction: crypto/tls implements none. No ticket is issued
// or kept, so every connection is a full handshake (§4.2, keystone F105).
func tls13Base() *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{TLS13Group},
		NextProtos:             []string{TLS13ALPN},
		SessionTicketsDisabled: true,
	}
}

// TLS13ClientConfig is the initiator's configuration. The server's
// certificate is never read for identity — layer A's proofs decide (§4.2) —
// so it is not verified, and no client certificate is offered.
func TLS13ClientConfig() *tls.Config {
	c := tls13Base()
	c.InsecureSkipVerify = true
	return c
}

// TLS13ServerConfig is the responder's configuration: a self-signed
// certificate nobody reads, and no client certificate requested.
func TLS13ServerConfig() (*tls.Config, error) {
	cert, err := tls13Certificate()
	if err != nil {
		return nil, err
	}
	c := tls13Base()
	c.Certificates = []tls.Certificate{cert}
	c.ClientAuth = tls.NoClientCert
	return c, nil
}

var (
	tls13CertOnce sync.Once
	tls13Cert     tls.Certificate
	tls13CertErr  error
)

// tls13Certificate is this process's self-signed certificate, made once: an
// Ed25519 key unrelated to the peer's identity, any subject.
func tls13Certificate() (tls.Certificate, error) {
	tls13CertOnce.Do(func() {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			tls13CertErr = err
			return
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(10 * 365 * 24 * time.Hour),
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
		if err != nil {
			tls13CertErr = err
			return
		}
		tls13Cert = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	})
	return tls13Cert, tls13CertErr
}

// TLS13Client runs the tls13 initiator over raw and returns the established
// session. A dialer calls it only for an address that names tls13. Any
// handshake failure or broken constraint closes raw.
func TLS13Client(raw net.Conn) (*Conn, error) {
	tc := tls.Client(raw, TLS13ClientConfig())
	return tls13Establish(tc, raw)
}

func tls13Server(raw net.Conn) (*Conn, error) {
	cfg, err := TLS13ServerConfig()
	if err != nil {
		raw.Close()
		return nil, err
	}
	tc := tls.Server(&recordConn{Conn: raw}, cfg)
	c, err := tls13Establish(tc, raw)
	if err == nil {
		c.rd = bufio.NewReaderSize(tc, tlsMaxPlaintext+tlsRecordSlack)
	}
	return c, err
}

const (
	// tlsMaxPlaintext is the largest plaintext a TLS 1.3 record carries
	// (RFC 8446 §5.1); a receiver's record_size_limit only lowers it.
	tlsMaxPlaintext = 1 << 14
	// tlsRecordSlack covers the content type byte and padding inside a
	// record's protected plaintext.
	tlsRecordSlack  = 256
	tlsRecordHeader = 5
)

// recordConn hands crypto/tls a responder's stream one TLS record at a time:
// no read returns a byte past the end of the record it is in. crypto/tls
// otherwise reads whatever the socket has, so before establishment a
// responder would hold input past the record carrying the authenticate's
// last byte, and count it toward §4.10(g) (-42-A DRAFT 5, K-02b-2 and
// K-02b-3). With it, the bytes read are exactly the records opened.
type recordConn struct {
	net.Conn
	hdr  [tlsRecordHeader]byte
	have int // header bytes read of the record being read
	left int // body bytes of that record not yet read
}

func (c *recordConn) Read(p []byte) (int, error) {
	if c.have < tlsRecordHeader {
		if len(p) > tlsRecordHeader-c.have {
			p = p[:tlsRecordHeader-c.have]
		}
		n, err := c.Conn.Read(p)
		copy(c.hdr[c.have:], p[:n])
		c.have += n
		if c.have == tlsRecordHeader {
			c.left = int(binary.BigEndian.Uint16(c.hdr[3:]))
			if c.left == 0 {
				c.have = 0
			}
		}
		return n, err
	}
	if len(p) > c.left {
		p = p[:c.left]
	}
	n, err := c.Conn.Read(p)
	if c.left -= n; c.left == 0 {
		c.have = 0
	}
	return n, err
}

func tls13Establish(tc *tls.Conn, raw net.Conn) (*Conn, error) {
	if err := tc.Handshake(); err != nil {
		raw.Close()
		return nil, fmt.Errorf("session: tls13 handshake: %w", err)
	}
	ch, err := TLS13Channel(tc.ConnectionState())
	if err != nil {
		raw.Close()
		return nil, err
	}
	return NewConn(tc, ch), nil
}

// TLS13Channel checks a completed handshake against §4.2 — each outcome
// read, never assumed from what was configured — and returns the
// established channel: the binding value is the RFC 9266 exporter.
func TLS13Channel(st tls.ConnectionState) (Channel, error) {
	switch {
	case st.Version != tls.VersionTLS13:
		return Channel{}, fmt.Errorf("%w: version %#x, not TLS 1.3", ErrTLS13Constraint, st.Version)
	case st.CurveID != TLS13Group:
		return Channel{}, fmt.Errorf("%w: negotiated group %v, not %v", ErrTLS13Constraint, st.CurveID, TLS13Group)
	case st.NegotiatedProtocol != TLS13ALPN:
		return Channel{}, fmt.Errorf("%w: ALPN %q, not %q", ErrTLS13Constraint, st.NegotiatedProtocol, TLS13ALPN)
	case st.DidResume:
		return Channel{}, fmt.Errorf("%w: a resumed handshake", ErrTLS13Constraint)
	}
	v, err := st.ExportKeyingMaterial(TLS13ExporterLabel, nil, 32)
	if err != nil {
		return Channel{}, fmt.Errorf("session: tls13 exporter: %w", err)
	}
	suite := tls.CipherSuiteName(st.CipherSuite) + "/" + st.CurveID.String()
	return Channel{Name: ChannelTLS13, Value: [32]byte(v), Suite: suite, Send: lenFramedSend{}, Recv: lenFramedRecv{}}, nil
}
