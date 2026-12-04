package session

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// tlsPair dials a tls13 client at a listener that runs Accept, with the
// client's configuration adjusted by mut.
func tlsPair(t *testing.T, a Accepting, mut func(*tls.Config)) (cli *Conn, srv *Conn, cliErr, srvErr error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		y, err := ln.Accept()
		if err != nil {
			srvErr = err
			return
		}
		_ = y.SetDeadline(time.Now().Add(5 * time.Second))
		srv, srvErr = Accept(y, a)
	}()
	x, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = x.SetDeadline(time.Now().Add(5 * time.Second))
	cfg := TLS13ClientConfig()
	if mut != nil {
		mut(cfg)
	}
	tc := tls.Client(x, cfg)
	cli, cliErr = tls13Establish(tc, x)
	<-done
	return
}

// TestTLS13EstablishesAndCarriesLayerS: both ends read the same exporter,
// name the channel tls13, and carry a stream larger than one message.
func TestTLS13EstablishesAndCarriesLayerS(t *testing.T) {
	cli, srv, ce, se := tlsPair(t, Accepting{TLS13: true}, nil)
	if ce != nil || se != nil {
		t.Fatalf("establish: client %v server %v", ce, se)
	}
	if cli.Channel() != ChannelTLS13 || srv.Channel() != ChannelTLS13 {
		t.Fatalf("channel %q / %q", cli.Channel(), srv.Channel())
	}
	if cli.Binding() != srv.Binding() || cli.Binding() == ([32]byte{}) {
		t.Fatalf("binding values differ or are zero")
	}
	payload := make([]byte, 2*65534+11)
	_, _ = rand.Read(payload)
	go func() { _, _ = cli.Write(payload); _ = cli.CloseWrite() }()
	got, err := io.ReadAll(srv)
	if err != nil || !bytes.Equal(got, payload) || !srv.PeerClosed() {
		t.Fatalf("read %d of %d, err %v, closed %v", len(got), len(payload), err, srv.PeerClosed())
	}
}

// opensslWithHybrid returns the openssl binary if it is OpenSSL with
// X25519MLKEM768, or skips — loudly, because this is the only test here
// whose oracle is not crypto/tls.
func opensslWithHybrid(t *testing.T) string {
	t.Helper()
	bin, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("SKIP, NOT A PASS: no openssl on PATH — the tls13 exporter is unchecked against a second stack")
	}
	out, _ := exec.Command(bin, "list", "-tls-groups").Output()
	if !bytes.Contains(out, []byte("X25519MLKEM768")) {
		t.Skip("SKIP, NOT A PASS: openssl lacks X25519MLKEM768 (needs 3.5+) — the tls13 exporter is unchecked against a second stack")
	}
	return bin
}

var keyingMaterial = regexp.MustCompile(`(?i)Keying material:\s*([0-9A-F]{64})`)

// TestTLS13ExporterAgreesWithOpenSSL is §9's exporter row at the scale a
// unit test can reach: the binding value go computes must equal what a
// second, independent TLS stack computes for the same connection, in both
// directions. Two peers on one stack agree with each other whatever the
// stack does (keystone F104: one stack derived the exporter secret with an
// empty Derive-Secret context instead of Hash("") and agreed only with
// itself); only a second stack can tell.
func TestTLS13ExporterAgreesWithOpenSSL(t *testing.T) {
	bin := opensslWithHybrid(t)
	exportArgs := []string{"-tls1_3", "-groups", "X25519MLKEM768", "-alpn", TLS13ALPN,
		"-keymatexport", TLS13ExporterLabel, "-keymatexportlen", "32"}

	t.Run("openssl client, go responder", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		got := make(chan [32]byte, 1)
		go func() {
			y, err := ln.Accept()
			if err != nil {
				return
			}
			_ = y.SetDeadline(time.Now().Add(10 * time.Second))
			c, err := Accept(y, Accepting{TLS13: true})
			if err != nil {
				t.Errorf("go responder: %v", err)
				close(got)
				return
			}
			got <- c.Binding()
			_, _ = io.Copy(io.Discard, c)
		}()
		cmd := exec.Command(bin, append([]string{"s_client", "-connect", ln.Addr().String()}, exportArgs...)...)
		cmd.Stdin = strings.NewReader("")
		out, _ := cmd.CombinedOutput()
		m := keyingMaterial.FindSubmatch(out)
		if m == nil {
			t.Fatalf("openssl s_client printed no keying material:\n%s", out)
		}
		want, _ := hex.DecodeString(string(m[1]))
		v, ok := <-got
		if !ok {
			t.Fatal("the go responder did not establish")
		}
		if !bytes.Equal(v[:], want) {
			t.Fatalf("go's binding value %x, openssl's exporter %x", v, want)
		}
	})

	t.Run("go initiator, openssl responder", func(t *testing.T) {
		dir := t.TempDir()
		key, crt := filepath.Join(dir, "k.pem"), filepath.Join(dir, "c.pem")
		if out, err := exec.Command(bin, "req", "-x509", "-newkey", "ed25519", "-nodes", "-subj", "/CN=x",
			"-days", "1", "-keyout", key, "-out", crt).CombinedOutput(); err != nil {
			t.Fatalf("openssl req: %v\n%s", err, out)
		}
		probe, _ := net.Listen("tcp", "127.0.0.1:0")
		port := probe.Addr().(*net.TCPAddr).Port
		probe.Close()
		var out lockedBuffer // exec copies into it while this test reads it
		srv := exec.Command(bin, append([]string{"s_server", "-accept", fmt.Sprint(port), "-key", key, "-cert", crt, "-naccept", "1"}, exportArgs...)...)
		srv.Stdout, srv.Stderr = &out, &out
		stdin, _ := srv.StdinPipe()
		if err := srv.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = stdin.Close(); _ = srv.Process.Kill(); _ = srv.Wait() }()
		var raw net.Conn
		var err error
		for i := 0; i < 50; i++ {
			if raw, err = net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if err != nil {
			t.Fatalf("openssl s_server never listened: %v\n%s", err, out.String())
		}
		_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
		c, err := TLS13Client(raw)
		if err != nil {
			t.Fatalf("go initiator against openssl: %v\n%s", err, out.String())
		}
		v := c.Binding()
		_ = c.Close()
		var m [][]byte
		for i := 0; i < 50 && m == nil; i++ {
			time.Sleep(50 * time.Millisecond)
			m = keyingMaterial.FindSubmatch([]byte(out.String()))
		}
		if m == nil {
			t.Fatalf("openssl s_server printed no keying material:\n%s", out.String())
		}
		want, _ := hex.DecodeString(string(m[1]))
		if !bytes.Equal(v[:], want) {
			t.Fatalf("go's binding value %x, openssl's exporter %x", v, want)
		}
	})
}

// TestTLS13RefusesABrokenConstraint: each outcome is read after the
// handshake, so an ALPN-less client or a classical-only group never yields a
// channel.
func TestTLS13RefusesABrokenConstraint(t *testing.T) {
	_, _, ce, se := tlsPair(t, Accepting{TLS13: true}, func(c *tls.Config) { c.NextProtos = nil })
	if ce == nil || se == nil {
		t.Fatalf("no ALPN: client %v server %v — both must end the connection", ce, se)
	}
	_, _, ce, _ = tlsPair(t, Accepting{TLS13: true}, func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} })
	if ce == nil {
		t.Fatal("a classical-only client completed a channel")
	}
	if _, err := TLS13Channel(tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519, NegotiatedProtocol: TLS13ALPN}); !errors.Is(err, ErrTLS13Constraint) {
		t.Fatalf("a classical group passed the check: %v", err)
	}
	if _, err := TLS13Channel(tls.ConnectionState{Version: tls.VersionTLS13, CurveID: TLS13Group, NegotiatedProtocol: TLS13ALPN, DidResume: true}); !errors.Is(err, ErrTLS13Constraint) {
		t.Fatalf("a resumed handshake passed the check: %v", err)
	}
}

// TestTLS13NeverResumes: a client that keeps a session cache and dials twice
// gets two full handshakes and two different binding values.
func TestTLS13NeverResumes(t *testing.T) {
	cache := tls.NewLRUClientSessionCache(4)
	a, _, ce, se := tlsPair(t, Accepting{TLS13: true}, func(c *tls.Config) { c.ClientSessionCache = cache })
	if ce != nil || se != nil {
		t.Fatal(ce, se)
	}
	_ = a.Close()
	b, _, ce, se := tlsPair(t, Accepting{TLS13: true}, func(c *tls.Config) { c.ClientSessionCache = cache })
	if ce != nil || se != nil {
		t.Fatalf("second dial: %v / %v (a resumed handshake is refused, a full one must succeed)", ce, se)
	}
	if a.Binding() == b.Binding() {
		t.Fatal("two connections share a binding value")
	}
}

// TestTLS13RefusedUnlessEnabled: a ClientHello at a listener that did not
// enable tls13 is closed with no byte.
func TestTLS13RefusedUnlessEnabled(t *testing.T) {
	_, _, ce, se := tlsPair(t, Accepting{}, nil)
	if ce == nil || !errors.Is(se, ErrUnknownChannel) {
		t.Fatalf("client %v, server %v", ce, se)
	}
}

// lockedBuffer is a bytes.Buffer a child process's output is copied into
// while the test reads it.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}
