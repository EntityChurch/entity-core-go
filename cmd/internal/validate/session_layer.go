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
// and S-12 against a peer started with --session: the flights, the
// handshake's refusals, the transport messages, the session-proof connect
// exchange and the authorship rule. It plays the active party the proposal's
// §7 harness names — it reads, tampers and replays — because a peer whose
// encryption was never switched on passes every honest-peer probe.
//
// It runs only in SessionMode; a plaintext peer has no session to drive.
const catSessionLayer = "session_layer"

// rawSession is a session the probe runs itself, below PeerClient: the raw
// transport and both cipher directions, so it can write anything — a
// tampered message, a frame before authenticate, a forged author.
type rawSession struct {
	conn    net.Conn
	binding [32]byte
	snd     *session.Sender
	sendCS  *session.CipherState // the same state snd seals with: for types Seal refuses
	rcv     *session.Receiver
	buf     []byte // DATA received, not yet framed
	sawData bool
}

// dialRawSession runs the initiator's flights over a fresh TCP connection.
func dialRawSession(addr string) (*rawSession, error) {
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	offer, _ := session.EncodeOffer([]string{session.SuiteName})
	init, err := session.NewInitiator(offer, 0)
	if err != nil {
		conn.Close()
		return nil, err
	}
	m1, err := init.WriteM1()
	if err != nil {
		conn.Close()
		return nil, err
	}
	if _, err := conn.Write(session.EncodeFlight1(offer, m1)); err != nil {
		conn.Close()
		return nil, err
	}
	f2, err := session.ReadFlight2(conn, 1, false)
	if err != nil {
		conn.Close()
		return nil, err
	}
	s, err := init.ReadM2(f2.M2)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return &rawSession{conn: conn, binding: s.Binding, snd: session.NewSender(s.Send), sendCS: s.Send, rcv: session.NewReceiver(s.Recv)}, nil
}

func (r *rawSession) close() { r.conn.Close() }

// readCiphertext reads one transport message's ciphertext, raw.
func (r *rawSession) readCiphertext() ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(r.conn, l[:]); err != nil {
		return nil, err
	}
	ct := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err := io.ReadFull(r.conn, ct)
	return ct, err
}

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
		if n > session.MaxPlaintext-1 {
			n = session.MaxPlaintext - 1
		}
		ts, err := r.snd.Seal(session.TypeData, p[:n], 0)
		if err != nil {
			return err
		}
		for _, t := range ts {
			if _, err := r.conn.Write(t); err != nil {
				return err
			}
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

// helloAndProof reads the responder's first frame and checks it.
func (r *rawSession) helloAndProof() (protocol.SessionHello, error) {
	env, err := r.readEnvelope()
	if err != nil {
		return protocol.SessionHello{}, fmt.Errorf("no first frame: %w", err)
	}
	return protocol.VerifySessionHello(env, "", r.binding[:], nil)
}

// authenticate sends kp's session authenticate (optionally reshaped by
// mutate) and returns the response status and code.
func (r *rawSession) authenticate(kp crypto.Keypair, remote crypto.PeerID, mutate func(map[hash.Hash]entity.Entity, *types.SessionAuthenticateData) (entity.Envelope, error)) (uint, string, error) {
	var env entity.Envelope
	var err error
	if mutate == nil {
		env, err = protocol.CreateSessionAuthenticate(kp, remote, r.binding[:], protocol.DefaultAdvertisedHashFormats(), protocol.DefaultAdvertisedKeyTypes(), nil, nil)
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
	return st, code, err
}

// sessionAuthEnvelope builds an authenticate EXECUTE from parts, for the
// refusal rows: params ad, a proof (role, peer_id, binding) signed by signer.
func sessionAuthEnvelope(remote crypto.PeerID, ad types.SessionAuthenticateData, role, proofPeer string, binding []byte, signer crypto.Keypair) (entity.Envelope, error) {
	params, err := ad.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	proof, err := types.SessionProofData{Role: role, PeerID: proofPeer, Binding: binding}.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	sid, err := signer.IdentityEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	sig, err := signEntity(proof.ContentHash, signer, sid)
	if err != nil {
		return entity.Envelope{}, err
	}
	raw, err := ecf.Encode(params)
	if err != nil {
		return entity.Envelope{}, err
	}
	exec, err := types.ExecuteData{RequestID: protocol.NewRequestID(), URI: "entity://" + string(remote) + "/system/protocol/connect",
		Operation: "authenticate", Params: cbor.RawMessage(raw)}.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	return entity.NewEnvelope(exec, map[hash.Hash]entity.Entity{proof.ContentHash: proof, sig.ContentHash: sig, sid.ContentHash: sid}), nil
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

func runSessionLayer(ctx context.Context, client *PeerClient) []CheckResult {
	if !SessionMode {
		return nil
	}
	addr := client.Addr()
	r := NewCheckRunner(catSessionLayer)
	r.Declare("session_malformed_flight_closed_no_byte", "V7 §4.6/§4.7 as amended by core post-0.8.3.25 — S-1 (K-1): a byte stream that is not a flight 1 (here an HTTP request line, and a plaintext §1.6 frame) is closed with no byte")
	r.Declare("session_wrong_length_m1_closed_no_byte", "V7 §4.6/§4.7 as amended by core post-0.8.3.25 — S-1 (K-1, K-13): under the supported offer[0], an M1 of the wrong length is closed with no byte")
	r.Declare("session_ek_modulus_check_closed_no_byte", "V7 §4.6/§4.7 as amended by core post-0.8.3.25 — S-1 (K-13): an e1 whose ek fails the FIPS 203 §7.2 modulus check (ByteEncode12(ByteDecode12(ek[0:1152])) ≠ ek[0:1152]) is closed with no byte")
	r.Declare("session_retry_under_first_supported_suite", "V7 §4.6/§4.7 as amended by core post-0.8.3.25 — S-1 (K-12): offered [unknown, suite], the responder answers retry 0x01 and the handshake completes under P′")
	r.Declare("session_no_common_suite_ff", "V7 §4.6/§4.7 as amended by core post-0.8.3.25 — S-1 (K-12): offered only suites it does not run, the responder answers 0xFF")
	r.Declare("session_suite_name_space_closed_no_byte", "V7 §4.6/§4.7 as amended by core post-0.8.3.25 — S-1 rev 5: a suite name with a byte outside 0x21–0x7E (a space) is a malformed offer, closed with no byte")
	r.Declare("session_hello_is_first_frame_and_encrypted", "V7 §4.6/§4.7 as amended by core post-0.8.3.25 — S-1/S-2 (K-11): the responder's first frame is its hello under the session's keys — the raw bytes after M2 carry no ECF of it — and its proof verifies over h")
	r.Declare("session_tampered_transport_ends_session", "V7 §4.6/§4.7 as amended by core post-0.8.3.25 — S-1 (K-13): a transport message that fails to decrypt ends the session; the peer sends nothing")
	r.Declare("session_unknown_transport_type_ends_session", "V7 §4.6/§4.7 as amended by core post-0.8.3.25 — S-1 (K-13): a transport message of an unknown type ends the session")
	r.Declare("session_bodied_rekey_ends_session", "V7 §4.6/§4.7 as amended by core post-0.8.3.25 — S-1 rev 5 (K-14): a REKEY with a body is malformed and ends the session")
	r.Declare("session_rekey_continues_both_directions", "V7 §4.6/§4.7 as amended by core post-0.8.3.25 — S-1 (K-14): the session continues across a REKEY sent by the initiator, padded")
	r.Declare("session_frame_before_authenticate_ends_session", "V7 §4.6/§4.7 as amended by core post-0.8.3.25 — S-2: before establishment the only frame accepted is authenticate; an EXECUTE ends the session with no frame")
	r.Declare("session_authenticate_foreign_binding_401", "V7 §4.6/§4.7 as amended by core post-0.8.3.25 — S-2 step 1 (K-4): an authenticate whose proof binds another session's h → 401 authentication_failed")
	r.Declare("session_authenticate_reflected_role_401", "V7 §4.6/§4.7 as amended by core post-0.8.3.25 — S-2 step 1: a proof with role \"responder\" → 401 authentication_failed")
	r.Declare("session_authenticate_bad_signature_401", "V7 §4.6/§4.7 as amended by core post-0.8.3.25 — S-2 step 2: a proof signed by a key other than authenticate.public_key → 401 authentication_failed")
	r.Declare("session_authenticate_identity_mismatch_401", "V7 §4.6/§4.7 as amended by core post-0.8.3.25 — S-2 step 3: a public_key that is not the peer_id's key → 401 identity_mismatch")
	r.Declare("session_authenticate_absent_protocols_400", "V7 §4.6/§4.7 as amended by core post-0.8.3.25 — S-2 step 0: authenticate.protocols empty → 400 invalid_request")
	r.Declare("session_authenticate_incompatible_protocol_400", "V7 §4.6/§4.7 as amended by core post-0.8.3.25 — S-2 step 0: no common protocol → 400 incompatible_protocol")
	r.Declare("session_authenticate_undecodable_peer_id_400", "V7 §4.6/§4.7 as amended by core post-0.8.3.25 — S-2 / §4.7 step 4: an authenticate.peer_id that does not decode → 400 invalid_request")
	r.Declare("session_refused_authenticate_ends_session", "V7 §4.6/§4.7 as amended by core post-0.8.3.25 — S-2 (rev 4): a refused authenticate is answered, then the session closes; an EXECUTE pipelined behind it is never answered")
	r.Declare("session_second_authenticate_409", "V7 §4.6/§4.7 as amended by core post-0.8.3.25 — S-2: a second authenticate on an established session → 409 connection_already_established")
	r.Declare("session_not_session_author_401", "V7 §4.6/§4.7 as amended by core post-0.8.3.25 — S-12 (K-22): an EXECUTE whose author is another peer → 401 not_session_author")
	r.Declare("session_unauthored_non_connect_401", "V7 §4.6/§4.7 as amended by core post-0.8.3.25 — S-12 rev 4: an EXECUTE with no author whose target is not system/protocol/connect → 401 not_session_author")
	r.Declare("session_renew_returns_current_grant", "V7 §4.6/§4.7 as amended by core post-0.8.3.25 — S-6 (K-8), rev 9 S-7: connect:renew on an established session returns the current grant, needing neither author nor capability, and the capability it mints carries expires_at")

	r.Declare("session_request_audience_other_400", "V7 §6.5/§5.2 as amended by core post-0.8.3.25 — S-5 (K-6): a signed request whose audience is another peer → 400 invalid_request")
	r.Declare("session_request_issued_ahead_stale_401", "V7 §5.2/§5.5 as amended by core post-0.8.3.25 — S-5 (K-6): issued_at ahead of the receiver by more than S → 401 stale_request, the refusal carrying the receiver's now")
	r.Declare("session_request_past_deadline_stale_401", "V7 §5.2/§5.5 as amended by core post-0.8.3.25 — S-5 (K-6): a request past issued_at + W_DEFAULT + S → 401 stale_request")
	r.Declare("session_request_lifetime_past_bound_refused_not_clamped", "V7 §5.2 as amended by core post-0.8.3.25 — S-5 rev 5 (K-20, Q-1): an unknown author's expires_at beyond issued_at + W → 401 stale_request carrying the bound, never clamped")
	r.Declare("session_request_id_over_128_bytes_400", "V7 §3.2 as amended by core post-0.8.3.25 — S-5: a request_id longer than 128 bytes → 400 invalid_request")
	r.Declare("session_request_executed_once", "V7 §5.2 as amended by core post-0.8.3.25 — S-5 (K-6): one signed request twice within its deadline → executed once, the second 409 duplicate_request_id")
	r.Declare("session_request_stripped_copy_first_genuine_executes", "V7 §5.2 as amended by core post-0.8.3.25 — S-5 (K-6): a copy with included stripped, sent first, is refused and does not pre-empt the genuine request, which executes")
	r.Declare("session_request_id_reused_across_reconnect_409", "V7 §5.2/§6.11 as amended by core post-0.8.3.25 — S-5 (K-19): a request_id reused by its author on a new session → 409 duplicate_request_id")
	r.Declare("session_close_answers_admitted_then_closes", "V7 §4.0 as amended by core post-0.8.3.25 — S-1 Close (K-25): a request admitted before the other end's CLOSE is answered, and the peer then sends its own CLOSE")
	r.Declare("session_response_names_its_request", "V7 §3.3 as amended by core post-0.8.3.25 — S-5 (K-7): an EXECUTE_RESPONSE names the content hash of the EXECUTE it answers")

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
		ts, _ := rs.snd.Seal(session.TypeData, []byte{0, 0, 0, 1, 0xa0}, 0)
		t := ts[len(ts)-1]
		t[len(t)-1] ^= 0x01
		if _, err := rs.conn.Write(t); err != nil {
			return FailCheck(err.Error())
		}
		if ok, why := rs.endsWithNoFrame(5 * time.Second); !ok {
			return FailCheck(why)
		}
		return PassCheck("one flipped tag bit ended the session with nothing sent")
	})
	r.Run("session_unknown_transport_type_ends_session", func() CheckOutcome {
		return transportRefusal(addr, 0x7a, nil)
	})
	r.Run("session_bodied_rekey_ends_session", func() CheckOutcome {
		return transportRefusal(addr, session.TypeRekey, []byte("x"))
	})
	r.Run("session_rekey_continues_both_directions", func() CheckOutcome {
		rs, _, sh, err := establishedRaw(addr)
		if err != nil {
			return FailCheck(err.Error())
		}
		defer rs.close()
		rk, err := rs.snd.Seal(session.TypeData, nil, 0)
		if err != nil {
			return FailCheck(err.Error())
		}
		// A REKEY with 5 bytes of padding (rev 5: padding on every type),
		// sealed on the raw state, then Rekey() at our end.
		pt := []byte{session.TypeRekey, 0, 0, 0, 0, 0}
		ct, err := rs.sendCS.EncryptWithAd(nil, pt)
		if err != nil {
			return FailCheck(err.Error())
		}
		rs.sendCS.Rekey()
		t := append([]byte{byte(len(ct) >> 8), byte(len(ct))}, ct...)
		if _, err := rs.conn.Write(rk[0]); err != nil {
			return FailCheck(err.Error())
		}
		if _, err := rs.conn.Write(t); err != nil {
			return FailCheck(err.Error())
		}
		st, code, err := rs.renew(sh.PeerID)
		if err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("after the initiator's REKEY, renew answered %d/%q, %v", st, code, err))
		}
		return PassCheck("an empty DATA and a padded REKEY, then a request answered under the new key")
	})
	r.Run("session_frame_before_authenticate_ends_session", func() CheckOutcome {
		rs, err := dialRawSession(addr)
		if err != nil {
			return FailCheck(err.Error())
		}
		defer rs.close()
		sh, err := rs.helloAndProof()
		if err != nil {
			return FailCheck(err.Error())
		}
		env, err := renewEnvelope(sh.PeerID)
		if err != nil {
			return FailCheck(err.Error())
		}
		if err := rs.sendFrame(env); err != nil {
			return FailCheck(err.Error())
		}
		if ok, why := rs.endsWithNoFrame(5 * time.Second); !ok {
			return FailCheck(why)
		}
		return PassCheck("a connect:renew before authenticate ended the session with no frame")
	})
	refusal := func(name string, wantStatus uint, wantCode string, build func(kp, other crypto.Keypair, sh protocol.SessionHello, b []byte) (entity.Envelope, error)) {
		r.Run(name, func() CheckOutcome {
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
			if ok, why := rs.endsWithNoFrame(5 * time.Second); !ok {
				return FailCheck(fmt.Sprintf("answered %d/%q, but then: %s (a refused authenticate ends the session)", st, code, why))
			}
			return PassCheck(fmt.Sprintf("%d/%q, then the session ended", st, code))
		})
	}
	baseAD := func(kp crypto.Keypair) types.SessionAuthenticateData {
		return types.SessionAuthenticateData{PeerID: string(kp.PeerID()), PublicKey: kp.PublicKeyBytes(), KeyType: crypto.KeyTypeString(kp.KeyType),
			Protocols: []string{"entity-core/1.0"}, Timestamp: uint64(time.Now().UnixMilli()),
			HashFormats: protocol.DefaultAdvertisedHashFormats(), KeyTypes: protocol.DefaultAdvertisedKeyTypes()}
	}
	refusal("session_authenticate_foreign_binding_401", 401, "authentication_failed", func(kp, _ crypto.Keypair, sh protocol.SessionHello, b []byte) (entity.Envelope, error) {
		foreign := append([]byte(nil), b...)
		foreign[0] ^= 0xFF
		return sessionAuthEnvelope(sh.PeerID, baseAD(kp), types.SessionRoleInitiator, string(kp.PeerID()), foreign, kp)
	})
	refusal("session_authenticate_reflected_role_401", 401, "authentication_failed", func(kp, _ crypto.Keypair, sh protocol.SessionHello, b []byte) (entity.Envelope, error) {
		return sessionAuthEnvelope(sh.PeerID, baseAD(kp), types.SessionRoleResponder, string(kp.PeerID()), b, kp)
	})
	refusal("session_authenticate_bad_signature_401", 401, "authentication_failed", func(kp, other crypto.Keypair, sh protocol.SessionHello, b []byte) (entity.Envelope, error) {
		return sessionAuthEnvelope(sh.PeerID, baseAD(kp), types.SessionRoleInitiator, string(kp.PeerID()), b, other)
	})
	refusal("session_authenticate_identity_mismatch_401", 401, "identity_mismatch", func(kp, other crypto.Keypair, sh protocol.SessionHello, b []byte) (entity.Envelope, error) {
		ad := baseAD(kp)
		ad.PublicKey = other.PublicKeyBytes() // peer_id stays kp's
		return sessionAuthEnvelope(sh.PeerID, ad, types.SessionRoleInitiator, string(kp.PeerID()), b, other)
	})
	refusal("session_authenticate_absent_protocols_400", 400, "invalid_request", func(kp, _ crypto.Keypair, sh protocol.SessionHello, b []byte) (entity.Envelope, error) {
		ad := baseAD(kp)
		ad.Protocols = nil
		return sessionAuthEnvelope(sh.PeerID, ad, types.SessionRoleInitiator, string(kp.PeerID()), b, kp)
	})
	refusal("session_authenticate_incompatible_protocol_400", 400, "incompatible_protocol", func(kp, _ crypto.Keypair, sh protocol.SessionHello, b []byte) (entity.Envelope, error) {
		ad := baseAD(kp)
		ad.Protocols = []string{"entity-core/99.0"}
		return sessionAuthEnvelope(sh.PeerID, ad, types.SessionRoleInitiator, string(kp.PeerID()), b, kp)
	})
	refusal("session_authenticate_undecodable_peer_id_400", 400, "invalid_request", func(kp, _ crypto.Keypair, sh protocol.SessionHello, b []byte) (entity.Envelope, error) {
		ad := baseAD(kp)
		ad.PeerID = "0OIl-not-base58"
		return sessionAuthEnvelope(sh.PeerID, ad, types.SessionRoleInitiator, ad.PeerID, b, kp)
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
		auth, err := sessionAuthEnvelope(sh.PeerID, ad, types.SessionRoleInitiator, string(kp.PeerID()), rs.binding[:], kp)
		if err != nil {
			return FailCheck(err.Error())
		}
		piped, err := renewEnvelope(sh.PeerID)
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
	r.Run("session_not_session_author_401", func() CheckOutcome {
		rs, _, sh, err := establishedRaw(addr)
		if err != nil {
			return FailCheck(err.Error())
		}
		defer rs.close()
		stranger, _ := crypto.Generate()
		sid, _ := stranger.IdentityEntity()
		params, res, err := buildSimpleGetParams()
		if err != nil {
			return FailCheck(err.Error())
		}
		raw, _ := ecf.Encode(params)
		exec, err := types.ExecuteData{RequestID: protocol.NewRequestID(), URI: "entity://" + string(sh.PeerID) + "/system/tree", Operation: "get",
			Params: cbor.RawMessage(raw), Resource: res, Author: sid.ContentHash, Capability: sid.ContentHash}.ToEntity()
		if err != nil {
			return FailCheck(err.Error())
		}
		sig, _ := signEntity(exec.ContentHash, stranger, sid)
		if err := rs.sendFrame(entity.NewEnvelope(exec, map[hash.Hash]entity.Entity{sid.ContentHash: sid, sig.ContentHash: sig})); err != nil {
			return FailCheck(err.Error())
		}
		return expectCode(rs, 401, "not_session_author")
	})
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
		return expectCode(rs, 401, "not_session_author")
	})
	r.Run("session_renew_returns_current_grant", func() CheckOutcome {
		rs, _, sh, err := establishedRaw(addr)
		if err != nil {
			return FailCheck(err.Error())
		}
		defer rs.close()
		env, err := renewEnvelope(sh.PeerID)
		if err != nil {
			return FailCheck(err.Error())
		}
		if err := rs.sendFrame(env); err != nil {
			return FailCheck(err.Error())
		}
		resp, err := rs.readEnvelope()
		if err != nil {
			return FailCheck("no answer to renew: " + err.Error())
		}
		st, code, rd, err := extractStatusAndCode(resp)
		if err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("renew answered %d/%q, %v", st, code, err))
		}
		// Core rev 9 S-7: the capability renewal mints carries expires_at.
		var ge entity.Entity
		var g types.CapabilityGrantData
		if ecf.Decode(rd.Result, &ge) != nil || ecf.Decode(ge.Data, &g) != nil || g.Token.IsZero() {
			return FailCheck("renew answered 200, but its result is not a capability grant naming a token")
		}
		tokEnt, ok := resp.Included[g.Token]
		if !ok {
			return FailCheck("renew's grant names a token its response does not carry, so its expires_at cannot be read")
		}
		tok, err := types.CapabilityTokenDataFromEntity(tokEnt)
		if err != nil {
			return FailCheck("renew's token does not decode: " + err.Error())
		}
		if tok.ExpiresAt == nil || *tok.ExpiresAt <= tok.CreatedAt {
			return FailCheck(fmt.Sprintf("the capability renew minted has expires_at %s (created_at %d); every capability connect:renew mints carries one after its created_at (rev 9 S-7)", fmtExp(tok.ExpiresAt), tok.CreatedAt))
		}
		return PassCheck(fmt.Sprintf("renew answered 200 with the current grant, its token expiring %d ms after it was created", *tok.ExpiresAt-tok.CreatedAt))
	})
	runSessionFreshness(client, r)
	r.Run("session_close_answers_admitted_then_closes", func() CheckOutcome {
		rs, _, sh, err := establishedRaw(addr)
		if err != nil {
			return FailCheck(err.Error())
		}
		defer rs.close()
		env, err := renewEnvelope(sh.PeerID)
		if err != nil {
			return FailCheck(err.Error())
		}
		var b bytes.Buffer
		_ = wire.WriteEnvelope(&b, env)
		ts, err := rs.snd.Seal(session.TypeData, b.Bytes(), 0)
		if err != nil {
			return FailCheck(err.Error())
		}
		cl, err := rs.snd.Seal(session.TypeClose, nil, 0)
		if err != nil {
			return FailCheck(err.Error())
		}
		for _, t := range append(ts, cl...) {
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
	r.Declare("discovery_dial_decides_on_received_peer_id", "V7 §4.7 as amended by core post-0.8.3.25 rev 6 S-2 #6 (K-17, through system/validate/discovery-dial) — a dial whose decision refuses the received peer_id ends with no authenticate at the responder; one that accepts it authenticates")
	r.Run("discovery_dial_decides_on_received_peer_id", func() CheckOutcome { return probeDiscoveryDialSeam(ctx, client) })
	r.Declare("clock_steps_without_discard", "V7 §5.2 as amended by core post-0.8.3.25 rev 5/6 S-5 (K-21, through system/validate/clock) — a request admitted, then the clock set back past its issue → its repeat is 409; a forward step of years with no discard → a fresh request is refused during it and served at once after it; R does not move without a discard (rev 9: D's advancement is a note, not driven)")
	r.Run("clock_steps_without_discard", func() CheckOutcome { return probeClockStepsWithoutDiscard(ctx, client) })
	return r.Results()
}

// renewEnvelope is a connect:renew EXECUTE — the session's own, no author.
func renewEnvelope(remote crypto.PeerID) (entity.Envelope, error) {
	p, err := buildAnyParams(map[string]interface{}{})
	if err != nil {
		return entity.Envelope{}, err
	}
	raw, err := ecf.Encode(p)
	if err != nil {
		return entity.Envelope{}, err
	}
	exec, err := types.ExecuteData{RequestID: protocol.NewRequestID(), URI: "entity://" + string(remote) + "/system/protocol/connect",
		Operation: "renew", Params: cbor.RawMessage(raw)}.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	return entity.NewEnvelope(exec, nil), nil
}

func (r *rawSession) renew(remote crypto.PeerID) (uint, string, error) {
	env, err := renewEnvelope(remote)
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
	return st, code, err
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

// transportRefusal sends one well-encrypted transport message of type typ
// with body after the hello, and requires the session to end with no frame.
func transportRefusal(addr string, typ byte, body []byte) CheckOutcome {
	rs, err := dialRawSession(addr)
	if err != nil {
		return FailCheck(err.Error())
	}
	defer rs.close()
	if _, err := rs.helloAndProof(); err != nil {
		return FailCheck(err.Error())
	}
	pt := append(append([]byte(nil), body...), typ)
	ct, err := rs.sendCS.EncryptWithAd(nil, pt)
	if err != nil {
		return FailCheck(err.Error())
	}
	t := make([]byte, 2, 2+len(ct))
	binary.BigEndian.PutUint16(t, uint16(len(ct)))
	if _, err := rs.conn.Write(append(t, ct...)); err != nil {
		return FailCheck(err.Error())
	}
	if ok, why := rs.endsWithNoFrame(5 * time.Second); !ok {
		return FailCheck(why)
	}
	return PassCheck(fmt.Sprintf("a transport message of type %#x (body %d bytes) ended the session", typ, len(body)))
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
		return sessionAuthEnvelope(sh.PeerID, ad, types.SessionRoleInitiator, ad.PeerID, rs.binding[:], kp)
	})
}

// s5Request is a tree:get from client, re-authored with mutate applied to its
// EXECUTE and re-signed by the client — the S-5 rows' way to send a request
// with a chosen audience, issued_at, expires_at or request_id.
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

func runSessionFreshness(client *PeerClient, r *CheckRunner) {
	now := func() uint64 { return uint64(time.Now().UnixMilli()) }
	expect := func(mutate func(*types.ExecuteData), status uint, code string, also func(types.ErrorData) string) CheckOutcome {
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
		if also != nil {
			if why := also(ed); why != "" {
				return FailCheck(why)
			}
		}
		return PassCheck(fmt.Sprintf("%d/%q", st, ed.Code))
	}
	r.Run("session_request_audience_other_400", func() CheckOutcome {
		other, _ := crypto.Generate()
		return expect(func(e *types.ExecuteData) { e.Audience = string(other.PeerID()) }, 400, "invalid_request", nil)
	})
	// Core rev 6 S-5 (K-6/K-20): every stale_request carries `now`, the
	// receiver's F in milliseconds; a lifetime refusal also carries `bound`,
	// so a sender tells the two apart by bound's presence.
	nowInMs := func(ed types.ErrorData) string {
		if ed.Now == 0 {
			return "the refusal does not carry the receiver's now"
		}
		if d := int64(ed.Now) - int64(now()); d > 86_400_000 || d < -86_400_000 {
			return fmt.Sprintf("now=%d is not milliseconds since the Unix epoch near this clock (rev 6: both fields are milliseconds)", ed.Now)
		}
		return ""
	}
	validityRefusal := func(ed types.ErrorData) string {
		if why := nowInMs(ed); why != "" {
			return why
		}
		if ed.Bound != 0 {
			return fmt.Sprintf("a validity refusal carries bound=%d; rev 6 reserves bound for the lifetime refusal, so a sender can tell the two apart", ed.Bound)
		}
		return ""
	}
	r.Run("session_request_issued_ahead_stale_401", func() CheckOutcome {
		return expect(func(e *types.ExecuteData) { e.IssuedAt = now() + 600_000 }, 401, "stale_request", validityRefusal)
	})
	r.Run("session_request_past_deadline_stale_401", func() CheckOutcome {
		return expect(func(e *types.ExecuteData) { e.IssuedAt = now() - 400_000 }, 401, "stale_request", validityRefusal)
	})
	r.Run("session_request_lifetime_past_bound_refused_not_clamped", func() CheckOutcome {
		// "An unknown author's": the harness may hold a policy entry by now
		// (its seam authority, core rev 7 R-3), which extends its bound
		// toward W_max. A fresh identity has none.
		kp, err := crypto.Generate()
		if err != nil {
			return FailCheck("generate key: " + err.Error())
		}
		fresh, err := connectAsKeypair(context.Background(), client.addr, kp)
		if err != nil {
			return FailCheck("a fresh identity could not connect, so the row cannot run: " + err.Error())
		}
		defer fresh.Close()
		env, err := s5Request(fresh, func(e *types.ExecuteData) {
			e.IssuedAt = now()
			exp := e.IssuedAt + 3_600_000
			e.ExpiresAt = &exp
		})
		if err != nil {
			return FailCheck(err.Error())
		}
		st, _, ed, err := sendExact(fresh, env)
		if err != nil {
			return FailCheck("no answer: " + err.Error())
		}
		if st != 401 || ed.Code != "stale_request" {
			return FailCheck(fmt.Sprintf("answered %d/%q, want 401/\"stale_request\" (refused, never clamped)", st, ed.Code))
		}
		if ed.Bound == 0 {
			return FailCheck("the refusal does not carry the bound that refused it")
		}
		if why := nowInMs(ed); why != "" {
			return FailCheck(why + " (rev 6: every stale_request carries now, the lifetime refusal too)")
		}
		return PassCheck(fmt.Sprintf("401/\"stale_request\" carrying bound=%d and now", ed.Bound))
	})
	r.Run("session_request_id_over_128_bytes_400", func() CheckOutcome {
		return expect(func(e *types.ExecuteData) { e.RequestID = strings.Repeat("r", 129) }, 400, "invalid_request", nil)
	})
	r.Run("session_request_executed_once", func() CheckOutcome {
		env, err := s5Request(client, func(*types.ExecuteData) {})
		if err != nil {
			return FailCheck(err.Error())
		}
		if st, _, ed, err := sendExact(client, env); err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("first send answered %d/%q, %v", st, ed.Code, err))
		}
		st, _, ed, err := sendExact(client, env)
		if err != nil || st != 409 || ed.Code != "duplicate_request_id" {
			return FailCheck(fmt.Sprintf("the same signed request again answered %d/%q, %v; want 409 duplicate_request_id", st, ed.Code, err))
		}
		return PassCheck("executed once; the repeat is 409 duplicate_request_id")
	})
	r.Run("session_request_stripped_copy_first_genuine_executes", func() CheckOutcome {
		env, err := s5Request(client, func(*types.ExecuteData) {})
		if err != nil {
			return FailCheck(err.Error())
		}
		stripped := entity.NewEnvelope(env.Root, nil)
		if st, _, _, err := sendExact(client, stripped); err != nil || st == 200 {
			return FailCheck(fmt.Sprintf("a copy with included stripped answered %d, %v; it cannot verify", st, err))
		}
		if st, _, ed, err := sendExact(client, env); err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("the genuine request after a stripped copy answered %d/%q, %v — only a verified request is recorded", st, ed.Code, err))
		}
		return PassCheck("the stripped copy was refused and the genuine request executed")
	})
	r.Run("session_request_id_reused_across_reconnect_409", func() CheckOutcome {
		env, err := s5Request(client, func(*types.ExecuteData) {})
		if err != nil {
			return FailCheck(err.Error())
		}
		if st, _, _, err := sendExact(client, env); err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("first send answered %d, %v", st, err))
		}
		other, err := NewPeerClientWithKeypair(client.Addr(), client.Keypair())
		if err != nil {
			return FailCheck(err.Error())
		}
		defer other.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := other.Connect(ctx); err != nil {
			return FailCheck(err.Error())
		}
		for _, ch := range other.PerformHandshake(ctx) {
			if ch.Severity == Fail {
				return FailCheck("reconnect: " + ch.Message)
			}
		}
		st, _, ed, err := sendExact(other, env)
		if err != nil || st != 409 || ed.Code != "duplicate_request_id" {
			return FailCheck(fmt.Sprintf("the same request on a new session answered %d/%q, %v; records are per author, across sessions", st, ed.Code, err))
		}
		return PassCheck("409 on the new session: the record is the author's, not the session's")
	})
	r.Run("session_response_names_its_request", func() CheckOutcome {
		env, err := s5Request(client, func(*types.ExecuteData) {})
		if err != nil {
			return FailCheck(err.Error())
		}
		st, rd, _, err := sendExact(client, env)
		if err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("answered %d, %v", st, err))
		}
		if rd.Request != env.Root.ContentHash {
			return FailCheck(fmt.Sprintf("the response names request %s, want the EXECUTE's hash %s", rd.Request, env.Root.ContentHash))
		}
		return PassCheck("the response's request is the EXECUTE's content hash")
	})
}
