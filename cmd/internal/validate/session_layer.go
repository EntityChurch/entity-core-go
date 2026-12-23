package validate

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/session"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/core/wire"
)

// The session_layer category drives core post-0.8.3.25 S-1, S-2, S-4, S-6
// and S-12 against a session peer (go's default): the flights, the
// handshake's refusals, the transport messages, the session-proof connect
// exchange and the authorship rule. It plays the active party the proposal's
// §7 harness names — it reads, tampers and replays — because a peer whose
// encryption was never switched on passes every honest-peer probe.
//
// It runs only in SessionMode; a plaintext peer has no session to drive.
const catSessionLayer = "session_layer"

// rawSession is a session the probe runs itself, below PeerClient: the raw
// transport and both channel directions, so it can write anything — a
// tampered message, a frame before authenticate, a forged author.
type rawSession struct {
	conn    net.Conn // the stream layer S reads and writes (for tls13, the TLS connection)
	under   net.Conn // the TCP connection under it
	tap     *tapConn // every byte read from under, as it crossed the wire
	binding [32]byte
	ch      session.Channel // ch.Send protects any plaintext: for types Seal refuses
	snd     *session.Sender
	rcv     *session.Receiver
	buf     []byte // DATA received, not yet framed
	sawData bool

	// Set by helloAndProof and an honest authenticate: the responder's hello
	// (its formats, which the session's renew is authored under), the
	// identity this session runs as, and the authenticate's answer.
	hello    protocol.SessionHello
	kp       crypto.Keypair
	authed   bool
	authResp entity.Envelope
}

// dialRawSession runs the run's binding's initiator over a fresh TCP
// connection. A peer that bounds handshakes begun per second (§4.10(h))
// closes a session past the bound with no byte, and the rows before this one
// can spend a second's budget from this host; so a handshake that read no
// byte at all is tried once more after the window. Any refusal that sent a byte is the first
// attempt's answer.
func dialRawSession(addr string) (*rawSession, error) {
	rs, silent, err := dialRawSessionOnce(addr)
	if err == nil || !silent {
		return rs, err
	}
	time.Sleep(handshakeRateWindow)
	if rs, _, err2 := dialRawSessionOnce(addr); err2 == nil {
		return rs, nil
	} else {
		return nil, fmt.Errorf("%v; again after the handshake-rate window: %v", err, err2)
	}
}

// dialRawSessionOnce is one attempt; silent reports a handshake the peer
// closed before sending any byte.
func dialRawSessionOnce(addr string) (*rawSession, bool, error) {
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return nil, false, err
	}
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	tap := &tapConn{Conn: conn}
	s, ch, err := sessionInitiate(tap)
	if err != nil {
		conn.Close()
		return nil, len(tap.wire()) == 0, err
	}
	_ = s.SetDeadline(time.Now().Add(20 * time.Second))
	return &rawSession{conn: s, under: conn, tap: tap, binding: ch.Value, ch: ch, snd: session.NewSender(ch.Send), rcv: session.NewReceiver(ch.Recv)}, false, nil
}

// tapConn keeps a copy of every byte read through it, and counts every byte
// written: what crossed the wire, whatever the binding above made of it.
type tapConn struct {
	net.Conn
	mu      sync.Mutex
	read    []byte
	written int64
}

func (t *tapConn) Write(p []byte) (int, error) {
	n, err := t.Conn.Write(p)
	t.mu.Lock()
	t.written += int64(n)
	t.mu.Unlock()
	return n, err
}

// sent is how many bytes the probe has written to the wire so far: from the
// session's first byte, the binding's exchange included.
func (t *tapConn) sent() int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.written
}

func (t *tapConn) Read(p []byte) (int, error) {
	n, err := t.Conn.Read(p)
	t.mu.Lock()
	t.read = append(t.read, p[:n]...)
	t.mu.Unlock()
	return n, err
}

func (t *tapConn) wire() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]byte(nil), t.read...)
}

func (r *rawSession) close() { r.conn.Close(); r.under.Close() }

// readCiphertext reads one transport message as the binding delimits it, still protected.
func (r *rawSession) readCiphertext() ([]byte, error) { return r.ch.Recv.ReadMessage(r.conn) }

// readEnvelope returns the next §1.6 frame the peer sent, decoded.
func (r *rawSession) readEnvelope() (entity.Envelope, error) {
	for {
		if len(r.buf) >= 4 {
			n := int(binary.BigEndian.Uint32(r.buf))
			if len(r.buf) >= 4+n {
				env, err := wire.DecodeFrame(r.buf[4 : 4+n])
				r.buf = r.buf[4+n:]
				return env, err
			}
		}
		ct, err := r.readCiphertext()
		if err != nil {
			return entity.Envelope{}, err
		}
		typ, body, err := r.rcv.Open(ct)
		if err != nil {
			return entity.Envelope{}, err
		}
		switch typ {
		case session.TypeData:
			r.sawData = r.sawData || len(body) > 0
			r.buf = append(r.buf, body...)
		case session.TypeClose:
			return entity.Envelope{}, io.EOF
		}
	}
}

// sendFrame seals one §1.6 frame carrying env.
func (r *rawSession) sendFrame(env entity.Envelope) error {
	var b bytes.Buffer
	if err := wire.WriteEnvelope(&b, env); err != nil {
		return err
	}
	return r.sendData(b.Bytes())
}

func (r *rawSession) sendData(p []byte) error {
	for len(p) > 0 {
		n := len(p)
		if max := r.snd.MaxBody(); n > max {
			n = max
		}
		t, err := r.snd.Seal(session.TypeData, p[:n])
		if err != nil {
			return err
		}
		if _, err := r.conn.Write(t); err != nil {
			return err
		}
		p = p[n:]
	}
	return nil
}

// endsWithNoFrame reports whether the peer ends the session without sending
// another frame: EOF, a CLOSE, or a closed transport, with no DATA.
func (r *rawSession) endsWithNoFrame(within time.Duration) (bool, string) {
	_ = r.conn.SetReadDeadline(time.Now().Add(within))
	before := r.sawData
	r.buf = nil
	_, err := r.readEnvelope()
	if err == nil {
		return false, "the peer answered with a frame"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return false, fmt.Sprintf("the session stayed open past %s", within)
	}
	if !before && r.sawData {
		return false, "the peer sent DATA before ending the session"
	}
	return true, err.Error()
}

// endsWithClose is a refused authenticate's close (core §4.2 as amended by
// -42-A DRAFT 6): after the refusal the responder closes as §4.0 closes a
// session, CLOSE first. The next transport message it sends is that CLOSE —
// no frame before it, and not a bare end of the transport.
func (r *rawSession) endsWithClose(within time.Duration) (bool, string) {
	if len(r.buf) > 0 {
		return false, fmt.Sprintf("the peer sent %d byte(s) of DATA past the refusal before its CLOSE", len(r.buf))
	}
	_ = r.conn.SetReadDeadline(time.Now().Add(within))
	for {
		ct, err := r.readCiphertext()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return false, fmt.Sprintf("no CLOSE within %s", within)
			}
			return false, "the transport ended with no CLOSE (" + err.Error() + ")"
		}
		typ, body, err := r.rcv.Open(ct)
		if err != nil {
			return false, "a transport message that does not open: " + err.Error()
		}
		if typ == session.TypeClose {
			return true, ""
		}
		if len(body) > 0 {
			r.sawData = true
			return false, fmt.Sprintf("the peer sent DATA (%d bytes) before its CLOSE", len(body))
		}
	}
}

// endsWithNoByte is §4.0's whole obligation for a message that fails the
// binding's protection or is malformed: the session ends "with no byte
// sent". endsWithNoFrame proves less — a protected CLOSE, an empty DATA or a
// message of unknown type all read as "no frame" — so a peer that answers
// with its own CLOSE passed it (conformance ROUTING-2026-11-28-g, G-DIFF-1).
// Over ecs and plain every byte after the probe is read raw off TCP; over
// tls13 the read is the TLS stream, because the binding's own close_notify
// is TLS's, not a transport message (ENTITY-CHANNEL-TLS13 §3).
func (r *rawSession) endsWithNoByte(within time.Duration) (bool, string) {
	_ = r.conn.SetReadDeadline(time.Now().Add(within))
	_ = r.under.SetReadDeadline(time.Now().Add(within))
	var (
		sent []byte
		err  error
		b    [512]byte
	)
	if r.ch.Name == session.ChannelTLS13 {
		for err == nil {
			var n int
			n, err = r.conn.Read(b[:])
			sent = append(sent, b[:n]...)
		}
	} else {
		mark := len(r.tap.wire())
		for err == nil {
			_, err = r.tap.Read(b[:])
		}
		sent = r.tap.wire()[mark:]
	}
	if len(sent) > 0 {
		return false, fmt.Sprintf("the peer sent %d byte(s) before ending the session (first %#x): §4.0 ends it with no byte sent, and a CLOSE is a byte", len(sent), sent[0])
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return false, fmt.Sprintf("the session stayed open past %s", within)
	}
	return true, err.Error()
}

// helloAndProof reads the responder's first frame and checks it.
func (r *rawSession) helloAndProof() (protocol.SessionHello, error) {
	env, err := r.readEnvelope()
	if err != nil {
		return protocol.SessionHello{}, fmt.Errorf("no first frame: %w", err)
	}
	sh, err := protocol.VerifySessionHello(env, "", r.ch.Name, r.binding[:])
	if err == nil {
		r.hello = sh
	}
	return sh, err
}

// authenticate sends kp's session authenticate (optionally reshaped by
// mutate) and returns the response status and code.
func (r *rawSession) authenticate(kp crypto.Keypair, remote crypto.PeerID, mutate func(map[hash.Hash]entity.Entity, *types.SessionAuthenticateData) (entity.Envelope, error)) (uint, string, error) {
	var env entity.Envelope
	var err error
	if mutate == nil {
		env, err = protocol.CreateSessionAuthenticate(kp, remote, r.ch.Name, r.binding[:], protocol.DefaultAdvertisedHashFormats(), protocol.DefaultAdvertisedKeyTypes(), nil, nil)
	} else {
		ad := types.SessionAuthenticateData{
			PeerID: string(kp.PeerID()), PublicKey: kp.PublicKeyBytes(), KeyType: crypto.KeyTypeString(kp.KeyType),
			Protocols: []string{"entity-core/1.0"}, Timestamp: uint64(time.Now().UnixMilli()),
			HashFormats: protocol.DefaultAdvertisedHashFormats(), KeyTypes: protocol.DefaultAdvertisedKeyTypes(),
		}
		inc := map[hash.Hash]entity.Entity{}
		env, err = mutate(inc, &ad)
	}
	if err != nil {
		return 0, "", err
	}
	if err := r.sendFrame(env); err != nil {
		return 0, "", err
	}
	resp, err := r.readEnvelope()
	if err != nil {
		return 0, "", err
	}
	st, code, _, err := extractStatusAndCode(resp)
	if err == nil && st == 200 && mutate == nil {
		r.noteAuthenticated(kp, resp)
	}
	return st, code, err
}

// sessionAuthEnvelope builds an authenticate EXECUTE from parts, for the
// refusal rows: params ad, a proof (role, peer_id, channel, declarations =
// the params' hash, binding) signed by signer.
func sessionAuthEnvelope(remote crypto.PeerID, ad types.SessionAuthenticateData, role, proofPeer, channel string, binding []byte, signer crypto.Keypair) (entity.Envelope, error) {
	params, err := ad.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	return sessionAuthEnvelopeDeclaring(remote, params, params.ContentHash, role, proofPeer, channel, binding, signer)
}

// sessionAuthEnvelopeDeclaring is sessionAuthEnvelope with the proof's
// declarations chosen by the caller (K-2's mismatch row).
func sessionAuthEnvelopeDeclaring(remote crypto.PeerID, params entity.Entity, declarations hash.Hash, role, proofPeer, channel string, binding []byte, signer crypto.Keypair) (entity.Envelope, error) {
	proof, err := types.SessionProofData{Role: role, PeerID: proofPeer, Channel: channel, Declarations: declarations, Binding: binding}.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	sid, err := signer.IdentityEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	// §4.5a item 1b: authenticate and its proof's signature cross before a
	// format is negotiated and are authored under the floor, whatever this
	// run's home. Under -hash-format sha384 these were 0x01, and every row
	// built here measured §4.7 step 4's format refusal instead of its own step
	// once the peer judged it (2026-11-22).
	sig, err := types.SignatureData{Target: proof.ContentHash, Signer: sid.ContentHash,
		Signature: signer.Sign(proof.ContentHash.Bytes())}.ToEntityFormat(hash.AlgorithmSHA256)
	if err != nil {
		return entity.Envelope{}, err
	}
	raw, err := ecf.Encode(params)
	if err != nil {
		return entity.Envelope{}, err
	}
	exec, err := types.ExecuteData{RequestID: protocol.NewRequestID(), URI: "system/protocol/connect",
		Operation: "authenticate", Params: cbor.RawMessage(raw)}.ToEntityFormat(hash.AlgorithmSHA256)
	if err != nil {
		return entity.Envelope{}, err
	}
	return entity.NewEnvelope(exec, map[hash.Hash]entity.Entity{proof.ContentHash: proof, sig.ContentHash: sig, sid.ContentHash: sid}), nil
}

// soleProofHash is the hash of the one session-proof in an included map built
// by sessionAuthEnvelope.
func soleProofHash(inc map[hash.Hash]entity.Entity) hash.Hash {
	for h, e := range inc {
		if e.Type == types.TypeSessionProof {
			return h
		}
	}
	return hash.Hash{}
}

// establishedRaw dials a raw session and authenticates as a fresh key.
func establishedRaw(addr string) (*rawSession, crypto.Keypair, protocol.SessionHello, error) {
	r, err := dialRawSession(addr)
	if err != nil {
		return nil, crypto.Keypair{}, protocol.SessionHello{}, err
	}
	sh, err := r.helloAndProof()
	if err != nil {
		r.close()
		return nil, crypto.Keypair{}, protocol.SessionHello{}, err
	}
	kp, _ := crypto.Generate()
	st, code, err := r.authenticate(kp, sh.PeerID, nil)
	if err != nil || st != 200 {
		r.close()
		return nil, crypto.Keypair{}, protocol.SessionHello{}, fmt.Errorf("authenticate answered %d/%q, %v", st, code, err)
	}
	return r, kp, sh, nil
}

func runSessionLayer(ctx context.Context, client *PeerClient, newClient func() (*PeerClient, error), declaredMaxPayload int) []CheckResult {
	if !SessionMode {
		// The session is core (B C-11), so a run without it is not a clean
		// category: it is one that was not measured, and a skip counts as a
		// failure. Returning nothing here printed exactly what a pass prints.
		r := NewCheckRunner(catSessionLayer)
		r.Declare("session_layer_measured", "V7 §4.6/§4.7 (0.8.3.26) and §9.0 as amended by core post-0.8.3.25 B C-11 — the session is core; this run had no session, so none of it was measured")
		r.Run("session_layer_measured", func() CheckOutcome {
			return SkipCheck("this run never called UseChannel: the peer's session was not measured")
		})
		return r.Results()
	}
	addr := client.Addr()
	r := NewCheckRunner(catSessionLayer)
	// The six S-1 handshake rows speak ecs's flight 1, so they measure a
	// peer only at an address that names ecs (channel DRAFT 4 §4.3, F116: an
	// address serves the binding it names, and a dialer speaks only that one
	// there). Run against a plain or tls13 address they measure the harness.
	if Channel == session.ChannelECS {
		r.Declare("session_malformed_flight_closed_no_byte", "ENTITY-CHANNEL-ECS §2 — S-1 (K-1): a byte stream that is not a flight 1 (here an HTTP request line, and a plaintext frame, ENTITY-CORE-PROTOCOL §1.6) is closed with no byte")
		r.Declare("session_wrong_length_m1_closed_no_byte", "ENTITY-CHANNEL-ECS §2 — S-1 (K-1, K-13): under the supported offer[0], an M1 of the wrong length is closed with no byte")
		r.Declare("session_ek_modulus_check_closed_no_byte", "ENTITY-CHANNEL-ECS §2 — S-1 (K-13): an e1 whose ek fails the modulus check of FIPS 203 section 7.2 (ByteEncode12(ByteDecode12(ek[0:1152])) ≠ ek[0:1152]) is closed with no byte")
		r.Declare("session_retry_under_first_supported_suite", "ENTITY-CHANNEL-ECS §2 — S-1 (K-12): offered [unknown, suite], the responder answers retry 0x01 and the handshake completes under P′")
		r.Declare("session_no_common_suite_ff", "ENTITY-CHANNEL-ECS §2 — S-1 (K-12): offered only suites it does not run, the responder answers 0xFF")
		r.Declare("session_suite_name_space_closed_no_byte", "ENTITY-CHANNEL-ECS §2 — S-1 rev 5: a suite name with a byte outside 0x21–0x7E (a space) is a malformed offer, closed with no byte")
	}
	switch Channel {
	case session.ChannelECS:
		r.Declare("session_hello_is_first_frame_and_encrypted", "ENTITY-CORE-PROTOCOL §4.0, ENTITY-CHANNEL-ECS §2–§3 — S-1/S-2 (K-11): the responder's first frame is its hello under the session's keys — the raw bytes after M2 carry no ECF of it — and its proof verifies over h")
		r.Declare("session_tampered_transport_ends_session", "ENTITY-CORE-PROTOCOL §4.0 Transport messages, ENTITY-CHANNEL-ECS §3 — S-1 (K-13): a transport message that fails to decrypt ends the session with no byte sent")
	case session.ChannelPlain:
		r.Declare("plain_hello_is_first_frame_in_the_clear", "core channel proposal §4.4 (DRAFT 3): over plain the responder's first frame is its hello, carried len16 ‖ type ‖ body with no protection, and its proof verifies over plain's binding value")
		r.Declare("plain_open_unknown_version_closed_no_byte", "core channel proposal §4.4 (DRAFT 3) / §4.0 Agility: \"ECP\" with a version byte this responder does not run is closed with no byte")
	case session.ChannelTLS13:
		r.Declare("tls13_hello_is_first_frame_and_encrypted", "core channel proposal §4.2 (DRAFT 3): over tls13 the responder's first frame is its hello inside TLS application data — the bytes on the wire carry no ECF of it — and its proof verifies over the RFC 9266 exporter")
		r.Declare("tls13_forged_record_ends_session", "core channel proposal §4.2 / C-1: a TLS application-data record that fails to authenticate ends the session; the peer sends no frame")
		r.Declare("tls13_without_alpn_no_channel", "core channel proposal §4.2: ALPN entity-core/1 is required at both ends; a ClientHello without it gets no channel — no hello frame arrives")
		r.Declare("tls13_classical_group_no_channel", "core channel proposal §4.2 / C-1: an initiator offering only a classical group (X25519) gets no channel")
		r.Declare("tls13_never_resumes", "core channel proposal §4.2 (DRAFT 2, F105): an initiator that keeps a session cache and dials twice gets two full handshakes — no resumed handshake completes")
	}
	r.Declare("session_unknown_transport_type_ends_session", "ENTITY-CORE-PROTOCOL §4.0 Transport messages — S-1 (K-13): a transport message of an unknown type ends the session with no byte sent; a CLOSE is a byte")
	r.Declare("session_close_with_body_ends_session", "ENTITY-CORE-PROTOCOL §4.0 Transport messages — S-1 (K-13): a CLOSE with a body is malformed and ends the session with no byte")
	r.Declare("session_former_rekey_type_ends_session", "ENTITY-CORE-PROTOCOL §4.0 Transport messages — S-1 rev 12 (K-13): type 0x03, revision 5's REKEY, is an unknown type and ends the session with no byte")
	r.Declare("session_frame_before_authenticate_ends_session", "ENTITY-CORE-PROTOCOL §4.2, §4.7 steps 1a and 2 — before establishment the only frame accepted is authenticate: a connect:renew, an authored EXECUTE at a non-connect path, and a connect whose operation is not text each end the session with no frame")
	r.Declare("session_hello_proof_names_its_channel", "core channel proposal §3 (K-1, DRAFT 2): the responder's session proof names the binding its value came from — channel = the binding this session runs over")
	r.Declare("session_hello_proof_covers_its_declarations", "core channel proposal §3 (K-2, DRAFT 3): the responder's session proof carries declarations = the content hash of the hello it is sent with")
	r.Declare("session_authenticate_empty_hash_formats_400_incompatible", "ENTITY-CORE-PROTOCOL §4.5, §4.7 step 6 as amended by core PROPOSAL-POST-0.8.3.41-A DRAFT 3 Z6, row Z-j — an authenticate whose hash_formats is a present [] → 400 incompatible_hash_format, never §4.5's absent default; the session ends")
	r.Declare("session_authenticate_empty_key_types_400_unsupported", "ENTITY-CORE-PROTOCOL §4.5, §4.7 step 7 as amended by core PROPOSAL-POST-0.8.3.41-A DRAFT 3 Z6, row Z-j — an authenticate whose key_types is a present [] → 400 unsupported_key_type, never §4.5's absent default; the session ends")
	r.Declare("session_authenticate_other_declarations_401", "core channel proposal §3 (K-2, DRAFT 3) / §4.6 step 1: an authenticate whose proof's declarations is not the hash of the authenticate it arrived with → 401 authentication_failed")
	r.Declare("session_authenticate_other_channel_401", "core channel proposal §3 (K-1, DRAFT 2): an authenticate whose proof names a binding other than the session's → 401 authentication_failed at step 1")
	r.Declare("session_authenticate_foreign_binding_401", "ENTITY-CORE-PROTOCOL §4.6/§4.7 — S-2 step 1 (K-4): an authenticate whose proof binds another session's h → 401 authentication_failed")
	r.Declare("session_authenticate_two_proofs_401", "V7 §4.6/§4.7 as amended by core post-0.8.3.25 B C-5 (ruled 2026-10-13): an authenticate carrying two session-proofs — its own, valid, and another key's, valid for that key — → 401 authentication_failed at step 1: a verifier that picks one has let the sender choose which proof is checked")
	r.Declare("session_authenticate_reflected_role_401", "ENTITY-CORE-PROTOCOL §4.6/§4.7 — S-2 step 1: a proof with role \"responder\" → 401 authentication_failed")
	r.Declare("session_authenticate_bad_signature_401", "ENTITY-CORE-PROTOCOL §4.6/§4.7 — S-2 step 2: a proof signed by a key other than authenticate.public_key → 401 authentication_failed")
	r.Declare("session_authenticate_identity_mismatch_401", "ENTITY-CORE-PROTOCOL §4.6/§4.7 — S-2 step 3: a public_key that is not the peer_id's key → 401 identity_mismatch")
	r.Declare("session_authenticate_absent_protocols_400", "ENTITY-CORE-PROTOCOL §4.6/§4.7 — S-2 step 0: authenticate.protocols empty → 400 invalid_request")
	r.Declare("session_authenticate_incompatible_protocol_400", "ENTITY-CORE-PROTOCOL §4.6/§4.7 — S-2 step 0: no common protocol → 400 incompatible_protocol")
	r.Declare("session_authenticate_undecodable_peer_id_400", "ENTITY-CORE-PROTOCOL §4.6/§4.7 — S-2 / §4.7 step 4: an authenticate.peer_id that does not decode → 400 invalid_request")
	r.Declare("session_authenticate_wide_key_type_peer_id_400_unsupported", "ENTITY-CORE-PROTOCOL §7.3, §7.4, §4.7 step 7 — an authenticate.peer_id whose key_type varint is FE 02 (382), a minimal three-byte code (16384) or a minimal nine-byte code decodes (§7.4 checks no form) → 400 unsupported_key_type; a ten-byte varint does not decode → 400 invalid_request (step 4)")
	r.Declare("session_refused_authenticate_ends_session", "ENTITY-CORE-PROTOCOL §4.6/§4.7 — S-2 (rev 4): a refused authenticate is answered, then the session closes; an EXECUTE pipelined behind it is never answered")
	r.Declare("session_second_authenticate_409", "ENTITY-CORE-PROTOCOL §4.6/§4.7 — S-2: a second authenticate on an established session → 409 connection_already_established")
	declareSessionCarried(r)
	declareSessionFold27(r)
	declareSessionAmend28(r)
	declareAbsentRequiredMemberRow(r)
	declareSessionPost08329(r)
	r.Declare("session_unauthored_non_connect_401", "V7 §4.6/§4.7/§6.5 as amended by core post-0.8.3.25 B C-14 (ruled 2026-10-13): an EXECUTE with no author whose target is not system/protocol/connect → 401 authentication_failed — §5.2's signature step is what an absent author fails (was not_session_author under S-12 rev 4)")
	r.Declare("session_renew_returns_current_grant", "ENTITY-CORE-PROTOCOL §4.6/§4.7 — S-6 (K-8): connect:renew on an established session returns the current grant, needing neither author nor capability, and carries its token")
	if Channel == session.ChannelPlain {
		r.Declare("plain_http_request_line_closed_no_byte", "core channel proposal §4.4 (DRAFT 4) / carried-request §9: a plain responder closes an HTTP request line at the first byte that is not \"ECP\", with no byte sent")
	}

	if ExpectPlainRefused {
		r.Declare("plain_refused_unless_enabled", "core channel proposal §4.4 rule 3 (DRAFT 3): \"ECP\" at a responder whose operator did not enable plain is closed with no byte (run -plain-refused only against a peer started without plain)")
	}
	r.Declare("session_close_answers_admitted_then_closes", "V7 §4.0 as amended by core post-0.8.3.25 — S-1 Close (K-25): a request admitted before the other end's CLOSE is answered, and the peer then sends its own CLOSE")
	r.Declare("session_response_carries_its_request_id", "V7 §4.2a / §6.11 (0.8.3.26): an EXECUTE_RESPONSE answers a request sent on that session and is correlated by its request_id. Carried-request DRAFT 2 §3a returns `request` beside it; session_response_signed_names_its_request drives that")

	if ExpectPlainRefused {
		r.Run("plain_refused_unless_enabled", func() CheckOutcome {
			if ok, why := closedNoByte(addr, append([]byte("ECP\x01"), make([]byte, 32)...)); !ok {
				return FailCheck(why)
			}
			return PassCheck("a plain open was closed with no byte by a responder that did not enable plain")
		})
	}
	if Channel == session.ChannelECS {
		r.Run("session_malformed_flight_closed_no_byte", func() CheckOutcome {
			for _, probe := range [][]byte{[]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"), {0, 0, 0, 5, 0xa1, 0x61, 0x61, 0x61, 0x61}} {
				if ok, why := closedNoByte(addr, probe); !ok {
					return FailCheck(fmt.Sprintf("%q: %s", probe, why))
				}
			}
			return PassCheck("an HTTP request line and a plaintext frame were each closed with no byte")
		})
		r.Run("session_wrong_length_m1_closed_no_byte", func() CheckOutcome {
			offer, _ := session.EncodeOffer([]string{session.SuiteName})
			if ok, why := closedNoByte(addr, append(offer, session.EncodeMessage(make([]byte, session.M1Len-1))...)); !ok {
				return FailCheck(why)
			}
			return PassCheck("an M1 of 1,215 bytes under the supported suite was closed with no byte")
		})
		r.Run("session_ek_modulus_check_closed_no_byte", func() CheckOutcome {
			offer, _ := session.EncodeOffer([]string{session.SuiteName})
			init, _ := session.NewInitiator(offer, 0)
			m1, err := init.WriteM1()
			if err != nil {
				return FailCheck(err.Error())
			}
			bad := append([]byte(nil), m1...)
			for i := 32; i < 32+1152; i++ { // every 12-bit coefficient becomes 4095 ≥ q
				bad[i] = 0xFF
			}
			if ok, why := closedNoByte(addr, session.EncodeFlight1(offer, bad)); !ok {
				return FailCheck(why)
			}
			return PassCheck("an ek that fails the FIPS 203 §7.2 check was closed with no byte")
		})
		r.Run("session_retry_under_first_supported_suite", func() CheckOutcome {
			conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
			if err != nil {
				return FailCheck(err.Error())
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			offer, _ := session.EncodeOffer([]string{"Unknown_suite_for_K12", session.SuiteName})
			i0, _ := session.NewInitiator(offer, 0)
			m1, _ := i0.WriteM1()
			if _, err := conn.Write(session.EncodeFlight1(offer, m1)); err != nil {
				return FailCheck(err.Error())
			}
			f2, err := session.ReadFlight2(conn, 2, false)
			if err != nil || f2.Retry != 1 {
				return FailCheck(fmt.Sprintf("want retry 0x01, got %+v %v", f2, err))
			}
			i1, _ := session.NewInitiator(offer, 1)
			m1b, _ := i1.WriteM1()
			if _, err := conn.Write(session.EncodeMessage(m1b)); err != nil {
				return FailCheck(err.Error())
			}
			f2b, err := session.ReadFlight2(conn, 2, true)
			if err != nil {
				return FailCheck("after the retry: " + err.Error())
			}
			if _, err := i1.ReadM2(f2b.M2); err != nil {
				return FailCheck("M2′ under P′ = P ‖ 0x01 did not verify: " + err.Error())
			}
			return PassCheck("retry 0x01, then M2′ verified under P′")
		})
		r.Run("session_no_common_suite_ff", func() CheckOutcome {
			conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
			if err != nil {
				return FailCheck(err.Error())
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			offer, _ := session.EncodeOffer([]string{"Unknown_suite_for_K12"})
			if _, err := conn.Write(append(offer, session.EncodeMessage(make([]byte, 7))...)); err != nil {
				return FailCheck(err.Error())
			}
			var b [1]byte
			if _, err := io.ReadFull(conn, b[:]); err != nil || b[0] != 0xFF {
				return FailCheck(fmt.Sprintf("want 0xFF, got %#x %v", b[0], err))
			}
			return PassCheck("0xFF for a well-formed offer it cannot meet")
		})
		r.Run("session_suite_name_space_closed_no_byte", func() CheckOutcome {
			probe := append([]byte("ECS\x01\x01"), byte(len("A suite")))
			probe = append(probe, "A suite"...)
			if ok, why := closedNoByte(addr, append(probe, session.EncodeMessage(make([]byte, session.M1Len))...)); !ok {
				return FailCheck(why)
			}
			return PassCheck("a suite name containing a space was refused with no byte")
		})
	}
	if Channel == session.ChannelPlain {
		r.Run("plain_http_request_line_closed_no_byte", func() CheckOutcome {
			if ok, why := closedNoByte(addr, []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n")); !ok {
				return FailCheck(why)
			}
			return PassCheck("an HTTP request line at a plain address was closed with no byte")
		})
	}
	switch Channel {
	case session.ChannelECS:
		r.Run("session_hello_is_first_frame_and_encrypted", func() CheckOutcome {
			rs, err := dialRawSession(addr)
			if err != nil {
				return FailCheck(err.Error())
			}
			defer rs.close()
			ct, err := rs.readCiphertext()
			if err != nil {
				return FailCheck("no transport message after M2: " + err.Error())
			}
			for _, needle := range []string{types.TypeHello, types.TypeSessionProof, string(client.RemotePeerID())} {
				if bytes.Contains(ct, []byte(needle)) {
					return FailCheck(fmt.Sprintf("%q crossed in the clear after the exchange", needle))
				}
			}
			typ, body, err := rs.rcv.Open(ct)
			if err != nil || typ != session.TypeData {
				return FailCheck(fmt.Sprintf("the first transport message did not open as DATA: %#x %v", typ, err))
			}
			rs.buf = append(rs.buf, body...)
			if _, err := rs.helloAndProof(); err != nil {
				return FailCheck(err.Error())
			}
			return PassCheck("the hello arrived first, encrypted, and its proof verified over h")
		})
		r.Run("session_tampered_transport_ends_session", func() CheckOutcome {
			rs, err := dialRawSession(addr)
			if err != nil {
				return FailCheck(err.Error())
			}
			defer rs.close()
			if _, err := rs.helloAndProof(); err != nil {
				return FailCheck(err.Error())
			}
			t, _ := rs.snd.Seal(session.TypeData, []byte{0, 0, 0, 1, 0xa0})
			t[len(t)-1] ^= 0x01
			if _, err := rs.conn.Write(t); err != nil {
				return FailCheck(err.Error())
			}
			if ok, why := rs.endsWithNoByte(5 * time.Second); !ok {
				return FailCheck(why)
			}
			return PassCheck("one flipped tag bit ended the session with no byte sent")
		})
	case session.ChannelPlain:
		r.Run("plain_hello_is_first_frame_in_the_clear", func() CheckOutcome {
			// The first FRAME, not the first transport message: §4.0 C-5 lets a
			// frame span messages, split to the binding's largest DATA body,
			// and the split is not observable above the channel. So the frame
			// stream is reassembled from the DATA bodies (readEnvelope) and the
			// first frame is asserted. "In the clear" is the binding: the plain
			// open completed, and the proof must verify over plain's binding
			// value and name plain — a session over anything else cannot.
			rs, err := dialRawSession(addr)
			if err != nil {
				return FailCheck(err.Error())
			}
			defer rs.close()
			if rs.ch.Name != session.ChannelPlain {
				return FailCheck(fmt.Sprintf("the session ran over %q, not plain", rs.ch.Name))
			}
			if _, err := rs.helloAndProof(); err != nil {
				return FailCheck(err.Error())
			}
			return PassCheck("the first frame, reassembled from the DATA bodies, is the hello, in the clear, and its proof verified over plain's binding value")
		})
		r.Run("plain_open_unknown_version_closed_no_byte", func() CheckOutcome {
			if ok, why := closedNoByte(addr, append([]byte("ECP\x02"), make([]byte, 32)...)); !ok {
				return FailCheck(why)
			}
			return PassCheck("\"ECP\" 0x02 was closed with no byte")
		})
	case session.ChannelTLS13:
		runTLS13Rows(r, addr)
	}
	r.Run("session_unknown_transport_type_ends_session", func() CheckOutcome {
		return transportRefusal(addr, 0x7a, nil)
	})
	r.Run("session_close_with_body_ends_session", func() CheckOutcome {
		return transportRefusal(addr, session.TypeClose, []byte("x"))
	})
	r.Run("session_former_rekey_type_ends_session", func() CheckOutcome {
		return transportRefusal(addr, 0x03, nil)
	})
	r.Run("session_frame_before_authenticate_ends_session", func() CheckOutcome {
		// §4.2 "Anything else ends the session with no frame"; §4.7 step 1a
		// (a non-text operation is anything else) and step 2. Three arms, each
		// in its own session, all before authenticate (conformance -29-d
		// C-29d-4, their CORE-CHANNEL-PREAUTH-FRAME-1): the session's own
		// connect:renew; an AUTHORED EXECUTE at a non-connect path; connect
		// with an integer operation. Until 2026-11-30 only renew was driven,
		// so a peer answering the other two with a signed response passed.
		//
		// The renew is a bare one (§3.8: no author, no capability, empty
		// params), so the only thing wrong with it is that the session is not
		// established.
		arms := []struct {
			name  string
			build func(rs *rawSession, sh protocol.SessionHello) (entity.Envelope, error)
		}{
			{"connect:renew", func(*rawSession, protocol.SessionHello) (entity.Envelope, error) {
				return preAuthRenew()
			}},
			{"an authored tree:get", func(_ *rawSession, sh protocol.SessionHello) (entity.Envelope, error) {
				return preAuthAuthoredGet(sh.PeerID)
			}},
			{"connect with an integer operation", func(*rawSession, protocol.SessionHello) (entity.Envelope, error) {
				env, err := preAuthRenew()
				if err != nil {
					return entity.Envelope{}, err
				}
				return withRootMember(env, "operation", uint64(5))
			}},
		}
		var failed []string
		for _, a := range arms {
			rs, err := dialRawSession(addr)
			if err != nil {
				return FailCheck(a.name + ": " + err.Error())
			}
			sh, err := rs.helloAndProof()
			if err != nil {
				rs.close()
				return FailCheck(a.name + ": " + err.Error())
			}
			env, err := a.build(rs, sh)
			if err == nil {
				err = rs.sendFrame(env)
			}
			if err != nil {
				rs.close()
				return FailCheck(a.name + ": " + err.Error())
			}
			if ok, why := rs.endsWithNoFrame(5 * time.Second); !ok {
				failed = append(failed, a.name+": "+why)
			}
			rs.close()
		}
		if len(failed) > 0 {
			return FailCheck(strings.Join(failed, "; "))
		}
		return PassCheck("before authenticate, a connect:renew, an authored tree:get and a connect with an integer operation each ended the session with no frame")
	})
	// -41-B DRAFT 5 G1-a, G1-b, G1-c.
	runG1abRow(r, addr)
	runG1cRow(r, addr)
	// -41-B DRAFT 6 G1-d.
	runG1dRow(r, addr, declaredMaxPayload)
	// -42-A DRAFT 3 P1, P3, P4.
	runSession42aRows(r, addr, declaredMaxPayload)
	runSessionTruncationRows(r, addr)
	// CORE-PREADMISSION-REFUSAL-1 (b) and (f), in the core profile.
	declarePreadmissionCoreRows(r)
	runPreadmissionCoreRows(ctx, r, newClient, declaredMaxPayload)
	type refusalBuild = func(kp, other crypto.Keypair, sh protocol.SessionHello, b []byte) (entity.Envelope, error)
	refusalOutcome := func(wantStatus uint, wantCode string, build refusalBuild) CheckOutcome {
		{
			rs, err := dialRawSession(addr)
			if err != nil {
				return FailCheck(err.Error())
			}
			defer rs.close()
			sh, err := rs.helloAndProof()
			if err != nil {
				return FailCheck(err.Error())
			}
			kp, _ := crypto.Generate()
			other, _ := crypto.Generate()
			st, code, err := rs.authenticate(kp, sh.PeerID, func(inc map[hash.Hash]entity.Entity, ad *types.SessionAuthenticateData) (entity.Envelope, error) {
				return build(kp, other, sh, rs.binding[:])
			})
			if err != nil {
				return FailCheck("no answer: " + err.Error())
			}
			if st != wantStatus || code != wantCode {
				return FailCheck(fmt.Sprintf("answered %d/%q, want %d/%q", st, code, wantStatus, wantCode))
			}
			if ok, why := rs.endsWithClose(5 * time.Second); !ok {
				return FailCheck(fmt.Sprintf("answered %d/%q, but then: %s (a refused authenticate is answered, then the responder sends CLOSE and drains — core §4.2 as amended by -42-A DRAFT 6, P6-a)", st, code, why))
			}
			return PassCheck(fmt.Sprintf("%d/%q, then the responder's CLOSE", st, code))
		}
	}
	refusal := func(name string, wantStatus uint, wantCode string, build refusalBuild) {
		r.Run(name, func() CheckOutcome { return refusalOutcome(wantStatus, wantCode, build) })
	}
	baseAD := func(kp crypto.Keypair) types.SessionAuthenticateData {
		return types.SessionAuthenticateData{PeerID: string(kp.PeerID()), PublicKey: kp.PublicKeyBytes(), KeyType: crypto.KeyTypeString(kp.KeyType),
			Protocols: []string{"entity-core/1.0"}, Timestamp: uint64(time.Now().UnixMilli()),
			HashFormats: protocol.DefaultAdvertisedHashFormats(), KeyTypes: protocol.DefaultAdvertisedKeyTypes()}
	}
	refusal("session_authenticate_foreign_binding_401", 401, "authentication_failed", func(kp, _ crypto.Keypair, sh protocol.SessionHello, b []byte) (entity.Envelope, error) {
		foreign := append([]byte(nil), b...)
		foreign[0] ^= 0xFF
		return sessionAuthEnvelope(sh.PeerID, baseAD(kp), types.SessionRoleInitiator, string(kp.PeerID()), Channel, foreign, kp)
	})
	refusal("session_authenticate_other_channel_401", 401, "authentication_failed", func(kp, _ crypto.Keypair, sh protocol.SessionHello, b []byte) (entity.Envelope, error) {
		// A registered binding this session does not run over, over this
		// session's value.
		other := session.ChannelTLS13
		if Channel == session.ChannelTLS13 {
			other = session.ChannelECS
		}
		return sessionAuthEnvelope(sh.PeerID, baseAD(kp), types.SessionRoleInitiator, string(kp.PeerID()), other, b, kp)
	})
	r.Run("session_hello_proof_names_its_channel", func() CheckOutcome {
		rs, err := dialRawSession(addr)
		if err != nil {
			return FailCheck(err.Error())
		}
		defer rs.close()
		env, err := rs.readEnvelope()
		if err != nil {
			return FailCheck("no first frame: " + err.Error())
		}
		var proofs []types.SessionProofData
		for _, e := range env.Included {
			if e.Type != types.TypeSessionProof {
				continue
			}
			var pd types.SessionProofData
			if ecf.Decode(e.Data, &pd) != nil {
				return FailCheck("the hello's session-proof does not decode")
			}
			proofs = append(proofs, pd)
		}
		if len(proofs) != 1 {
			return FailCheck(fmt.Sprintf("the hello carries %d session-proofs, want one", len(proofs)))
		}
		if proofs[0].Channel != rs.ch.Name {
			return FailCheck(fmt.Sprintf("the responder's proof names channel %q, want %q, the binding this session runs over (K-1: the signature names the protocol its value came from)", proofs[0].Channel, rs.ch.Name))
		}
		return PassCheck(fmt.Sprintf("the responder's proof names channel %q", proofs[0].Channel))
	})
	refusal("session_authenticate_other_declarations_401", 401, "authentication_failed", func(kp, _ crypto.Keypair, sh protocol.SessionHello, b []byte) (entity.Envelope, error) {
		// The proof covers another authenticate's declarations: the same
		// params with a different protocols list.
		params, err := baseAD(kp).ToEntity()
		if err != nil {
			return entity.Envelope{}, err
		}
		other := baseAD(kp)
		other.Protocols = []string{"entity-core/1.0", "entity-core/9.9"}
		otherEnt, err := other.ToEntity()
		if err != nil {
			return entity.Envelope{}, err
		}
		return sessionAuthEnvelopeDeclaring(sh.PeerID, params, otherEnt.ContentHash, types.SessionRoleInitiator, string(kp.PeerID()), Channel, b, kp)
	})
	r.Run("session_hello_proof_covers_its_declarations", func() CheckOutcome {
		rs, err := dialRawSession(addr)
		if err != nil {
			return FailCheck(err.Error())
		}
		defer rs.close()
		env, err := rs.readEnvelope()
		if err != nil {
			return FailCheck("no first frame: " + err.Error())
		}
		for _, e := range env.Included {
			if e.Type != types.TypeSessionProof {
				continue
			}
			var pd types.SessionProofData
			if ecf.Decode(e.Data, &pd) != nil {
				return FailCheck("the hello's session-proof does not decode")
			}
			want, err := entity.NewEntityFormat(hash.AlgorithmSHA256, env.Root.Type, env.Root.Data)
			if err != nil {
				return FailCheck("hash the hello: " + err.Error())
			}
			if pd.Declarations != want.ContentHash {
				return FailCheck(fmt.Sprintf("the responder's proof covers declarations %v, want the hello's hash %s (K-2: no binding may alter the declarations)", pd.Declarations, want.ContentHash))
			}
			return PassCheck("the responder's proof covers the hello it is sent with")
		}
		return FailCheck("the hello carries no session-proof")
	})
	refusal("session_authenticate_reflected_role_401", 401, "authentication_failed", func(kp, _ crypto.Keypair, sh protocol.SessionHello, b []byte) (entity.Envelope, error) {
		return sessionAuthEnvelope(sh.PeerID, baseAD(kp), types.SessionRoleResponder, string(kp.PeerID()), Channel, b, kp)
	})
	// A peer that picks one of the two proofs passes a single attempt about
	// half the time, so one attempt is a coin toss, not a check. The included
	// map goes out in ECF key order, so a peer that takes the first entry
	// picks by hash: drive both orders, each twice with fresh keys, and every
	// attempt must be refused. When our proof's hash sits near an end of the
	// range, 64 second keys may all land on the wrong side (about 1 attempt in
	// 65): that is the probe's draw, not the peer's answer, so the attempt is
	// redrawn on a fresh session and key rather than failed.
	errNoOrder := errors.New("no second key landed on the wanted side")
	twoProofs := func(ownFirst bool) refusalBuild {
		return func(kp, _ crypto.Keypair, sh protocol.SessionHello, b []byte) (entity.Envelope, error) {
			env, err := sessionAuthEnvelope(sh.PeerID, baseAD(kp), types.SessionRoleInitiator, string(kp.PeerID()), Channel, b, kp)
			if err != nil {
				return env, err
			}
			own := soleProofHash(env.Included)
			for range 64 {
				other, err := crypto.Generate()
				if err != nil {
					return env, err
				}
				second, err := sessionAuthEnvelope(sh.PeerID, baseAD(other), types.SessionRoleInitiator, string(other.PeerID()), Channel, b, other)
				if err != nil {
					return env, err
				}
				if (bytes.Compare(own.Bytes(), soleProofHash(second.Included).Bytes()) < 0) != ownFirst {
					continue
				}
				for h, e := range second.Included {
					env.Included[h] = e
				}
				return env, nil
			}
			return env, fmt.Errorf("%w: no second key put its proof %s ours in 64 tries", errNoOrder, map[bool]string{true: "after", false: "before"}[ownFirst])
		}
	}
	r.Run("session_authenticate_two_proofs_401", func() CheckOutcome {
		for i, ownFirst := range []bool{true, false, true, false} {
			out := refusalOutcome(401, "authentication_failed", twoProofs(ownFirst))
			for redraw := 0; redraw < 8 && out.Severity() != Pass && strings.Contains(out.message, errNoOrder.Error()); redraw++ {
				out = refusalOutcome(401, "authentication_failed", twoProofs(ownFirst))
			}
			if out.Severity() != Pass {
				order := map[bool]string{true: "own proof first", false: "other key's proof first"}[ownFirst]
				out.message = fmt.Sprintf("attempt %d of 4 (%s): %s", i+1, order, out.message)
				return out
			}
		}
		return PassCheck("401/\"authentication_failed\" on all 4 attempts, both proof orders, each then the responder's CLOSE")
	})
	refusal("session_authenticate_bad_signature_401", 401, "authentication_failed", func(kp, other crypto.Keypair, sh protocol.SessionHello, b []byte) (entity.Envelope, error) {
		return sessionAuthEnvelope(sh.PeerID, baseAD(kp), types.SessionRoleInitiator, string(kp.PeerID()), Channel, b, other)
	})
	refusal("session_authenticate_identity_mismatch_401", 401, "identity_mismatch", func(kp, other crypto.Keypair, sh protocol.SessionHello, b []byte) (entity.Envelope, error) {
		ad := baseAD(kp)
		ad.PublicKey = other.PublicKeyBytes() // peer_id stays kp's
		return sessionAuthEnvelope(sh.PeerID, ad, types.SessionRoleInitiator, string(kp.PeerID()), Channel, b, other)
	})
	refusal("session_authenticate_absent_protocols_400", 400, "invalid_request", func(kp, _ crypto.Keypair, sh protocol.SessionHello, b []byte) (entity.Envelope, error) {
		ad := baseAD(kp)
		ad.Protocols = nil
		return sessionAuthEnvelope(sh.PeerID, ad, types.SessionRoleInitiator, string(kp.PeerID()), Channel, b, kp)
	})
	refusal("session_authenticate_incompatible_protocol_400", 400, "incompatible_protocol", func(kp, _ crypto.Keypair, sh protocol.SessionHello, b []byte) (entity.Envelope, error) {
		ad := baseAD(kp)
		ad.Protocols = []string{"entity-core/99.0"}
		return sessionAuthEnvelope(sh.PeerID, ad, types.SessionRoleInitiator, string(kp.PeerID()), Channel, b, kp)
	})
	// -41-A Z6, row Z-j (DRAFT 3): §4.5 defaults only an ABSENT hash_formats /
	// key_types; a present [] is a declared set that intersects nothing (§4.7
	// steps 6 and 7). The typed params drop [] (omitempty), so the member is
	// written raw and the proof covers those raw params.
	emptyList := func(member string) refusalBuild {
		return func(kp, _ crypto.Keypair, sh protocol.SessionHello, b []byte) (entity.Envelope, error) {
			base, err := ecf.Encode(baseAD(kp))
			if err != nil {
				return entity.Envelope{}, err
			}
			var m map[string]any
			if err := ecf.Decode(base, &m); err != nil {
				return entity.Envelope{}, err
			}
			m[member] = []any{}
			raw, err := ecf.Encode(m)
			if err != nil {
				return entity.Envelope{}, err
			}
			params, err := entity.NewEntityFormat(hash.AlgorithmSHA256, types.TypeAuthenticate, cbor.RawMessage(raw))
			if err != nil {
				return entity.Envelope{}, err
			}
			return sessionAuthEnvelopeDeclaring(sh.PeerID, params, params.ContentHash, types.SessionRoleInitiator, string(kp.PeerID()), Channel, b, kp)
		}
	}
	refusal("session_authenticate_empty_hash_formats_400_incompatible", 400, "incompatible_hash_format", emptyList("hash_formats"))
	refusal("session_authenticate_empty_key_types_400_unsupported", 400, "unsupported_key_type", emptyList("key_types"))
	refusal("session_authenticate_undecodable_peer_id_400", 400, "invalid_request", func(kp, _ crypto.Keypair, sh protocol.SessionHello, b []byte) (entity.Envelope, error) {
		ad := baseAD(kp)
		ad.PeerID = "0OIl-not-base58"
		return sessionAuthEnvelope(sh.PeerID, ad, types.SessionRoleInitiator, ad.PeerID, Channel, b, kp)
	})
	// §7.3's varint is not a uint8: rust and py both read the peer_id through
	// a second varint reader capped at two bytes and 0x01, and refused a code
	// that decodes as invalid_request (py -09-b §2.1). The nonce-handshake
	// rows that sent FF 01 do not run on a session.
	r.Run("session_authenticate_wide_key_type_peer_id_400_unsupported", func() CheckOutcome {
		shapes := []struct {
			label  string
			prefix []byte
			code   string
		}{
			{"key_type 382 (FE 02)", []byte{0xFE, 0x02, 0x01}, "unsupported_key_type"},
			{"key_type 16384, three bytes (80 80 01)", []byte{0x80, 0x80, 0x01, 0x01}, "unsupported_key_type"},
			{"minimal nine-byte key_type", []byte{0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01, 0x01}, "unsupported_key_type"},
			{"ten-byte key_type varint", []byte{0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00, 0x01}, "invalid_request"},
		}
		for _, sh := range shapes {
			pid := rawPeerID(sh.prefix, 32, 0x44)
			out := refusalOutcome(400, sh.code, func(kp, _ crypto.Keypair, hello protocol.SessionHello, b []byte) (entity.Envelope, error) {
				ad := baseAD(kp)
				ad.PeerID = pid
				return sessionAuthEnvelope(hello.PeerID, ad, types.SessionRoleInitiator, pid, Channel, b, kp)
			})
			if out.Severity() != Pass {
				out.message = sh.label + ": " + out.message
				return out
			}
		}
		return PassCheck("FE 02, three-byte and nine-byte key_type codes → 400 unsupported_key_type; a ten-byte varint → 400 invalid_request")
	})
	r.Run("session_refused_authenticate_ends_session", func() CheckOutcome {
		rs, err := dialRawSession(addr)
		if err != nil {
			return FailCheck(err.Error())
		}
		defer rs.close()
		sh, err := rs.helloAndProof()
		if err != nil {
			return FailCheck(err.Error())
		}
		kp, _ := crypto.Generate()
		ad := baseAD(kp)
		ad.Protocols = nil
		auth, err := sessionAuthEnvelope(sh.PeerID, ad, types.SessionRoleInitiator, string(kp.PeerID()), Channel, rs.binding[:], kp)
		if err != nil {
			return FailCheck(err.Error())
		}
		// The pipelined renew is a bare one: had the authenticate been
		// accepted, it would have been served.
		piped, err := preAuthRenew()
		if err != nil {
			return FailCheck(err.Error())
		}
		var b bytes.Buffer
		_ = wire.WriteEnvelope(&b, auth)
		_ = wire.WriteEnvelope(&b, piped)
		if err := rs.sendData(b.Bytes()); err != nil {
			return FailCheck(err.Error())
		}
		resp, err := rs.readEnvelope()
		if err != nil {
			return FailCheck("the refused authenticate was not answered: " + err.Error())
		}
		if st, _, _, _ := extractStatusAndCode(resp); st == 200 {
			return FailCheck("control: an authenticate with no protocols was accepted")
		}
		if ok, why := rs.endsWithNoFrame(5 * time.Second); !ok {
			return FailCheck("after the refusal: " + why + " — the request pipelined behind a refused authenticate must not be answered")
		}
		return PassCheck("refused, answered once, and the pipelined request was never answered")
	})
	r.Run("session_second_authenticate_409", func() CheckOutcome {
		rs, kp, sh, err := establishedRaw(addr)
		if err != nil {
			return FailCheck(err.Error())
		}
		defer rs.close()
		st, code, err := rs.authenticate(kp, sh.PeerID, nil)
		if err != nil {
			return FailCheck(err.Error())
		}
		if st != 409 || code != "connection_already_established" {
			return FailCheck(fmt.Sprintf("a second authenticate answered %d/%q, want 409/connection_already_established", st, code))
		}
		return PassCheck("409 connection_already_established")
	})
	runSessionCarried(r, addr)
	runSessionFold27(r, addr)
	runSessionAmend28(r, addr)
	runAbsentRequiredMemberRow(r, addr)
	runSessionPost08329(r, addr)
	r.Run("session_unauthored_non_connect_401", func() CheckOutcome {
		rs, _, sh, err := establishedRaw(addr)
		if err != nil {
			return FailCheck(err.Error())
		}
		defer rs.close()
		params, res, err := buildSimpleGetParams()
		if err != nil {
			return FailCheck(err.Error())
		}
		raw, _ := ecf.Encode(params)
		exec, err := types.ExecuteData{RequestID: protocol.NewRequestID(), URI: "entity://" + string(sh.PeerID) + "/system/tree", Operation: "get",
			Params: cbor.RawMessage(raw), Resource: res}.ToEntity()
		if err != nil {
			return FailCheck(err.Error())
		}
		if err := rs.sendFrame(entity.NewEnvelope(exec, nil)); err != nil {
			return FailCheck(err.Error())
		}
		return expectCode(rs, 401, "authentication_failed")
	})
	r.Run("session_renew_returns_current_grant", func() CheckOutcome {
		rs, _, _, err := establishedRaw(addr)
		if err != nil {
			return FailCheck(err.Error())
		}
		defer rs.close()
		resp, st, code, err := rs.renew()
		if err != nil {
			return FailCheck("no answer to renew: " + err.Error())
		}
		_, _, rd, err := extractStatusAndCode(resp)
		if err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("a bare renew answered %d/%q, %v", st, code, err))
		}
		// The token renew delivers is a capability grant the response carries.
		// Its lifetime is the session's policy entry's ttl_ms, none without
		// one (rev 12 S-6); handshake_token_lifetime_is_the_entry_s drives that.
		var ge entity.Entity
		var g types.CapabilityGrantData
		if ecf.Decode(rd.Result, &ge) != nil || ecf.Decode(ge.Data, &g) != nil || g.Token.IsZero() {
			return FailCheck("renew answered 200, but its result is not a capability grant naming a token")
		}
		tokEnt, ok := resp.Included[g.Token]
		if !ok {
			return FailCheck("renew's grant names a token its response does not carry")
		}
		if _, err := types.CapabilityTokenDataFromEntity(tokEnt); err != nil {
			return FailCheck("renew's token does not decode: " + err.Error())
		}
		return PassCheck("renew answered 200 with the current grant, carrying its token")
	})
	runSessionAudience(client, r)
	r.Run("session_close_answers_admitted_then_closes", func() CheckOutcome {
		rs, _, _, err := establishedRaw(addr)
		if err != nil {
			return FailCheck(err.Error())
		}
		defer rs.close()
		env, err := rs.bareRenew()
		if err != nil {
			return FailCheck(err.Error())
		}
		var b bytes.Buffer
		_ = wire.WriteEnvelope(&b, env)
		ts, err := rs.snd.Seal(session.TypeData, b.Bytes())
		if err != nil {
			return FailCheck(err.Error())
		}
		cl, err := rs.snd.Seal(session.TypeClose, nil)
		if err != nil {
			return FailCheck(err.Error())
		}
		for _, t := range [][]byte{ts, cl} {
			if _, err := rs.conn.Write(t); err != nil {
				return FailCheck(err.Error())
			}
		}
		_ = rs.conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		resp, err := rs.readEnvelope()
		if err != nil {
			return FailCheck("the request admitted before our CLOSE was not answered: " + err.Error())
		}
		if st, code, _, _ := extractStatusAndCode(resp); st != 200 {
			return FailCheck(fmt.Sprintf("the request before our CLOSE answered %d/%q", st, code))
		}
		if _, err := rs.readEnvelope(); !errors.Is(err, io.EOF) || !rs.rcv.Closed() {
			return FailCheck(fmt.Sprintf("after answering, the peer did not send its own CLOSE (%v)", err))
		}
		return PassCheck("answered what it admitted, then sent its own CLOSE")
	})
	// Core rev 6 #6 (K-17): the discovery decision exists only on a session,
	// so the row is the session layer's.
	return r.Results()
}

// preAuthAuthoredGet is a tree:get authored and signed by a fresh identity under
// a capability it minted for itself — a well-formed authored EXECUTE that a
// responder must not answer before authenticate (§4.2, §4.7 step 2).
func preAuthAuthoredGet(remote crypto.PeerID) (entity.Envelope, error) {
	kp, err := crypto.Generate()
	if err != nil {
		return entity.Envelope{}, err
	}
	id, err := kp.IdentityEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	capEnt, err := types.CapabilityTokenData{Grants: []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
	}}, Granter: types.SingleSigGranter(id.ContentHash), Grantee: id.ContentHash,
		CreatedAt: uint64(time.Now().UnixMilli())}.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	capSig, err := signEntity(capEnt.ContentHash, kp, id)
	if err != nil {
		return entity.Envelope{}, err
	}
	a := &carriedParty{kp: kp, id: id, peer: remote}
	return a.requestWith(capEnt, map[hash.Hash]entity.Entity{capEnt.ContentHash: capEnt, capSig.ContentHash: capSig}, func(*types.ExecuteData) {})
}

func expectCode(rs *rawSession, status uint, code string) CheckOutcome {
	_ = rs.conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp, err := rs.readEnvelope()
	if err != nil {
		return FailCheck("no answer: " + err.Error())
	}
	st, c, _, err := extractStatusAndCode(resp)
	if err != nil {
		return FailCheck(err.Error())
	}
	if st != status || c != code {
		return FailCheck(fmt.Sprintf("answered %d/%q, want %d/%q", st, c, status, code))
	}
	return PassCheck(fmt.Sprintf("%d/%q", st, c))
}

// transportRefusal sends one well-encrypted transport message (plaintext
// type ‖ body) after the hello, and requires the session to end with no frame.
func transportRefusal(addr string, typ byte, body []byte) CheckOutcome {
	rs, err := dialRawSession(addr)
	if err != nil {
		return FailCheck(err.Error())
	}
	defer rs.close()
	if _, err := rs.helloAndProof(); err != nil {
		return FailCheck(err.Error())
	}
	t, err := rs.ch.Send.Protect(append([]byte{typ}, body...))
	if err != nil {
		return FailCheck(err.Error())
	}
	if _, err := rs.conn.Write(t); err != nil {
		return FailCheck(err.Error())
	}
	if ok, why := rs.endsWithNoByte(5 * time.Second); !ok {
		return FailCheck(why)
	}
	return PassCheck(fmt.Sprintf("a transport message of type %#x (body %d bytes) ended the session with no byte sent", typ, len(body)))
}

// closedNoByte writes probe on a fresh connection and requires the peer to
// close it without writing a single byte.
func closedNoByte(addr string, probe []byte) (bool, string) {
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return false, err.Error()
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(probe); err != nil {
		return false, err.Error()
	}
	var b [1]byte
	n, err := conn.Read(b[:])
	if n > 0 {
		return false, fmt.Sprintf("the peer answered (first byte %#x)", b[0])
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return false, "the connection stayed open"
	}
	return true, ""
}

// sessionAuthStatus runs a session as kp and sends its authenticate with the
// params reshaped by edit (the proof still names ad.PeerID and is signed by
// kp), returning the response's status and code.
func sessionAuthStatus(addr string, kp crypto.Keypair, edit func(*types.SessionAuthenticateData)) (uint, string, error) {
	rs, err := dialRawSession(addr)
	if err != nil {
		return 0, "", err
	}
	defer rs.close()
	sh, err := rs.helloAndProof()
	if err != nil {
		return 0, "", err
	}
	ad := types.SessionAuthenticateData{PeerID: string(kp.PeerID()), PublicKey: kp.PublicKeyBytes(), KeyType: crypto.KeyTypeString(kp.KeyType),
		Protocols: []string{"entity-core/1.0"}, Timestamp: uint64(time.Now().UnixMilli()),
		HashFormats: protocol.DefaultAdvertisedHashFormats(), KeyTypes: protocol.DefaultAdvertisedKeyTypes()}
	edit(&ad)
	return rs.authenticate(kp, sh.PeerID, func(map[hash.Hash]entity.Entity, *types.SessionAuthenticateData) (entity.Envelope, error) {
		return sessionAuthEnvelope(sh.PeerID, ad, types.SessionRoleInitiator, ad.PeerID, Channel, rs.binding[:], kp)
	})
}

// s5Request is a tree:get from client, re-authored with mutate applied to its
// EXECUTE and re-signed by the client — the S-5 rows' way to send a request
// with a chosen audience.
func s5Request(client *PeerClient, mutate func(*types.ExecuteData)) (entity.Envelope, error) {
	params, res, err := buildSimpleGetParams()
	if err != nil {
		return entity.Envelope{}, err
	}
	env, err := client.BuildAuthenticatedExecute(protocol.NewRequestID(), serverTreeURI(client), "get", params, res)
	if err != nil {
		return entity.Envelope{}, err
	}
	ed, err := types.ExecuteDataFromEntity(env.Root)
	if err != nil {
		return entity.Envelope{}, err
	}
	mutate(&ed)
	saved := types.ExecuteDefaults
	types.ExecuteDefaults = nil // the row's fields stand as written
	root, err := ed.ToEntity()
	types.ExecuteDefaults = saved
	if err != nil {
		return entity.Envelope{}, err
	}
	sig, err := signEntity(root.ContentHash, client.Keypair(), client.IdentityEntity())
	if err != nil {
		return entity.Envelope{}, err
	}
	inc := map[hash.Hash]entity.Entity{}
	for h, e := range env.Included {
		if e.Type == types.TypeSignature {
			if sd, err := types.SignatureDataFromEntity(e); err == nil && sd.Target == env.Root.ContentHash {
				continue
			}
		}
		inc[h] = e
	}
	inc[sig.ContentHash] = sig
	return entity.NewEnvelope(root, inc), nil
}

// sendExact sends env on client's session as it is — no resend re-minting.
func sendExact(client *PeerClient, env entity.Envelope) (uint, types.ExecuteResponseData, types.ErrorData, error) {
	ed, _ := types.ExecuteDataFromEntity(env.Root)
	raw, err := client.sendAndReadResponse(context.Background(), ed.RequestID, env)
	if err != nil {
		return 0, types.ExecuteResponseData{}, types.ErrorData{}, err
	}
	var resp entity.Envelope
	if err := ecf.Decode(raw, &resp); err != nil {
		return 0, types.ExecuteResponseData{}, types.ErrorData{}, err
	}
	rd, err := types.ExecuteResponseDataFromEntity(resp.Root)
	if err != nil {
		return 0, rd, types.ErrorData{}, err
	}
	var errData types.ErrorData
	var re entity.Entity
	if ecf.Decode(rd.Result, &re) == nil && re.Type == types.TypeError {
		errData, _ = types.ErrorDataFromEntity(re)
	}
	return rd.Status, rd, errData, nil
}

// s5Outcome sends client's signed get with mutate applied and requires
// status/code. It runs over whichever channel client has: audience is a
// field of the signed request, not of the channel (§4.2a, §6.5).
func s5Outcome(client *PeerClient, mutate func(*types.ExecuteData), status uint, code string) CheckOutcome {
	env, err := s5Request(client, mutate)
	if err != nil {
		return FailCheck(err.Error())
	}
	st, _, ed, err := sendExact(client, env)
	if err != nil {
		return FailCheck("no answer: " + err.Error())
	}
	if st != status || ed.Code != code {
		return FailCheck(fmt.Sprintf("answered %d/%q, want %d/%q", st, ed.Code, status, code))
	}
	return PassCheck(fmt.Sprintf("%d/%q", st, ed.Code))
}

func runSessionAudience(client *PeerClient, r *CheckRunner) {
	r.Run("session_response_carries_its_request_id", func() CheckOutcome {
		env, err := s5Request(client, func(*types.ExecuteData) {})
		if err != nil {
			return FailCheck(err.Error())
		}
		st, rd, _, err := sendExact(client, env)
		if err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("answered %d, %v", st, err))
		}
		sent, err := types.ExecuteDataFromEntity(env.Root)
		if err != nil {
			return FailCheck("decode the sent EXECUTE: " + err.Error())
		}
		if rd.RequestID != sent.RequestID {
			return FailCheck(fmt.Sprintf("the response carries request_id %q, want the EXECUTE's %q", rd.RequestID, sent.RequestID))
		}
		return PassCheck("the response carries the EXECUTE's request_id")
	})
}
