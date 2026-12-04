package validate

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"net"
	"time"

	"go.entitychurch.org/entity-core-go/core/session"
	"go.entitychurch.org/entity-core-go/core/types"
)

// runTLS13Rows are session_layer's rows for a tls13 run (channel DRAFT 3
// §4.2, §9): the secure-binding rows ecs has (the hello is encrypted, a
// forged message ends the session) in tls13's form, and the binding's own
// constraints, each driven at the wire.
func runTLS13Rows(r *CheckRunner, addr string) {
	r.Run("tls13_hello_is_first_frame_and_encrypted", func() CheckOutcome {
		rs, err := dialRawSession(addr)
		if err != nil {
			return FailCheck(err.Error())
		}
		defer rs.close()
		if _, err := rs.helloAndProof(); err != nil {
			return FailCheck(err.Error())
		}
		// The control (keystone G-K30-3): a tap that records nothing passes
		// "nothing in the clear". The responder's ServerHello alone carries
		// X25519MLKEM768's 1088-byte ML-KEM ciphertext, so a tap holding less
		// did not see the handshake the hello rode on.
		seen := rs.tap.wire()
		if len(seen) < 1088 {
			return FailCheck(fmt.Sprintf("the tap recorded %d bytes, fewer than the handshake's ML-KEM ciphertext alone: it cannot show what crossed in the clear", len(seen)))
		}
		if bytes.Contains(seen, []byte(types.TypeHello)) || bytes.Contains(seen, []byte(types.TypeSessionProof)) {
			return FailCheck("the hello crossed the wire in the clear under tls13")
		}
		return PassCheck("the hello arrived first, nothing of it on the wire in the clear, and its proof verified over the exporter")
	})
	r.Run("tls13_forged_record_ends_session", func() CheckOutcome {
		rs, err := dialRawSession(addr)
		if err != nil {
			return FailCheck(err.Error())
		}
		defer rs.close()
		if _, err := rs.helloAndProof(); err != nil {
			return FailCheck(err.Error())
		}
		// An application-data record whose ciphertext is noise: it cannot
		// authenticate under the connection's keys.
		forged := []byte{0x17, 0x03, 0x03, 0x00, 0x20}
		forged = append(forged, bytes.Repeat([]byte{0xa5}, 0x20)...)
		if _, err := rs.under.Write(forged); err != nil {
			return FailCheck(err.Error())
		}
		if ok, why := rs.endsWithNoFrame(5 * time.Second); !ok {
			return FailCheck(why)
		}
		return PassCheck("a forged application-data record ended the session with no frame")
	})
	r.Run("tls13_without_alpn_no_channel", func() CheckOutcome {
		cfg := session.TLS13ClientConfig()
		cfg.NextProtos = nil
		return tls13NoChannel(addr, cfg, "a ClientHello without ALPN")
	})
	r.Run("tls13_classical_group_no_channel", func() CheckOutcome {
		cfg := session.TLS13ClientConfig()
		cfg.CurvePreferences = []tls.CurveID{tls.X25519}
		return tls13NoChannel(addr, cfg, "a ClientHello offering only X25519")
	})
	r.Run("tls13_never_resumes", func() CheckOutcome {
		cfg := session.TLS13ClientConfig()
		cfg.ClientSessionCache = tls.NewLRUClientSessionCache(4)
		for i := 1; i <= 2; i++ {
			conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
			if err != nil {
				return FailCheck(err.Error())
			}
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			tc := tls.Client(conn, cfg)
			err = tc.Handshake()
			if err == nil {
				// Read the hello so a ticket sent after the handshake, if
				// any, reaches the cache before the second dial.
				_, _ = tc.Read(make([]byte, 1))
			}
			st := tc.ConnectionState()
			conn.Close()
			if err != nil {
				return FailCheck(fmt.Sprintf("dial %d: %v", i, err))
			}
			if st.DidResume {
				return FailCheck(fmt.Sprintf("dial %d completed a resumed handshake", i))
			}
		}
		return PassCheck("two dials with a session cache, two full handshakes")
	})
}

// tls13NoChannel dials with cfg and requires that no channel results: the
// handshake fails, the initiator's own §4.2 check refuses it, or the
// responder ends the connection before any hello frame.
func tls13NoChannel(addr string, cfg *tls.Config, what string) CheckOutcome {
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return FailCheck(err.Error())
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	tc := tls.Client(conn, cfg)
	if err := tc.Handshake(); err != nil {
		return PassCheck(fmt.Sprintf("%s: the handshake failed (%v)", what, err))
	}
	n, err := tc.Read(make([]byte, 64))
	if n > 0 {
		return FailCheck(fmt.Sprintf("%s: the responder completed the handshake and sent %d bytes of application data (ALPN %q, group %v)", what, n, tc.ConnectionState().NegotiatedProtocol, tc.ConnectionState().CurveID))
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return FailCheck(fmt.Sprintf("%s: the responder kept the connection open", what))
	}
	return PassCheck(fmt.Sprintf("%s: the responder ended the connection with no frame", what))
}
