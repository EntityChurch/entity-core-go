package validate

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/session"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/core/wire"
)

const (
	p42aRef = "core PROPOSAL-POST-0.8.3.42-A DRAFT 6 §4 — before establishment the responder answers one frame, the session's first authenticate within the size and nesting-depth bounds; what is pipelined behind it is judged after it is decided: on the session if accepted, a size or depth refusal included, discarded unanswered if refused, the refusal followed by the responder's CLOSE and a drain that ends at the initiator's CLOSE; §4.10(g) counts through the protection of the unit its binding reads whole that carries the authenticate's last byte; every other frame, and a CLOSE, ends the session with no byte"

	// p42aPad is the byte string P4's pipelined frame carries: past §4.10(g)'s
	// recommended 64 KiB by a margin, and far inside (a)'s recommended 16 MiB.
	// A responder declaring (g) above it is not driven past its bound.
	p42aPad = 192 << 10
	// p42aControlPad is what P4-a's control carries inside the authenticate:
	// past (g)'s recommended 64 KiB, and short of (g) plus one whole
	// transport message, so a responder that reads the message ending a frame
	// whole and judges (g) at the frame's end is what refuses it.
	p42aControlPad = 96 << 10
	// p42aG is §4.10(g)'s recommended bound, the value P4's rows assume: no
	// wire declares a responder's (g), so each row that turns on it carries
	// controls that read a different value as "not driven".
	p42aG = 64 << 10
	// p42aChunk is the largest DATA body P4-c sends: small enough that every
	// transport message is one TLS record under tls13, so where each byte lands
	// on the wire is known before it is sent.
	p42aChunk = 1000
	// p42aDrainMore is what P4-b writes after the responder's CLOSE, before
	// its own: past (g) plus one unit again, so a drain that stopped at its
	// CLOSE or at (g) leaves input unread.
	p42aDrainMore = 128 << 10
)

// p42aOverhead is how a binding wraps a DATA body on the wire, for a body of at
// most p42aChunk bytes: the bytes before it and the bytes after it. ok is false
// for a binding whose message carries no bytes after its body (plain), where
// P4-c is not applicable.
func p42aOverhead(channel string) (before, after int64, ok bool) {
	switch channel {
	case session.ChannelECS:
		return 3, 16, true // len16 ‖ ChaCha20-Poly1305(type ‖ body) ‖ tag
	case session.ChannelTLS13:
		return 8, 17, true // record header ‖ len16 ‖ type ‖ body ‖ content type ‖ tag
	}
	return 3, 0, false
}

// sendClose sends the initiator's CLOSE.
func (r *rawSession) sendClose() error {
	t, err := r.snd.Seal(session.TypeClose, nil)
	if err == nil {
		_, err = r.conn.Write(t)
	}
	return err
}

// sendChunks sends frame as k DATA messages, as evenly as p42aChunk allows,
// one write per message.
func (r *rawSession) sendChunks(frame []byte, k int) error {
	for i := 0; i < k; i++ {
		n := (len(frame) + (k - i) - 1) / (k - i)
		t, err := r.snd.Seal(session.TypeData, frame[:n])
		if err != nil {
			return err
		}
		if _, err := r.conn.Write(t); err != nil {
			return err
		}
		frame = frame[n:]
	}
	return nil
}

// authenticateEndingAt sends, as the session's first frame, an honest
// authenticate padded so that the transport message carrying its last byte
// ends exactly at byte end of the session's input. It returns where the
// authenticate's last byte landed. Every byte's place is checked against what
// the wire took, so a packaging the probe did not achieve is reported, never
// judged.
func (r *rawSession) authenticateEndingAt(remote crypto.PeerID, end int64) (int64, error) {
	before, after, _ := p42aOverhead(r.ch.Name)
	ovh := before + after
	w0 := r.tap.sent()
	rest := end - w0
	k := int((rest + p42aChunk + ovh - 1) / (p42aChunk + ovh))
	want := rest - int64(k)*ovh
	kp, _ := crypto.Generate()
	build := func(pad int) ([]byte, error) {
		auth, err := sessionAuthEnvelope(remote, p42aAD(kp), types.SessionRoleInitiator, string(kp.PeerID()), r.ch.Name, r.binding[:], kp)
		if err != nil {
			return nil, err
		}
		b, err := cbor.Marshal(make([]byte, pad))
		if err != nil {
			return nil, err
		}
		if auth, err = withIncluded(auth, "app/42a-p4c-pad", b); err != nil {
			return nil, err
		}
		var f bytes.Buffer
		err = wire.WriteEnvelope(&f, auth)
		return f.Bytes(), err
	}
	pad := 1024
	var frame []byte
	for i := 0; i < 4; i++ {
		f, err := build(pad)
		if err != nil {
			return 0, err
		}
		if int64(len(f)) == want {
			frame = f
			break
		}
		pad += int(want - int64(len(f)))
	}
	if frame == nil {
		return 0, fmt.Errorf("probe: no authenticate of exactly %d bytes", want)
	}
	if err := r.sendChunks(frame, k); err != nil {
		return 0, err
	}
	if got := r.tap.sent(); got != end {
		return 0, fmt.Errorf("probe: the wire took %d bytes through the authenticate's message, not the %d planned; the packaging was not achieved", got, end)
	}
	return end - after, nil
}

// p42aAD is an honest initiator's authenticate data for kp.
func p42aAD(kp crypto.Keypair) types.SessionAuthenticateData {
	return types.SessionAuthenticateData{PeerID: string(kp.PeerID()), PublicKey: kp.PublicKeyBytes(), KeyType: crypto.KeyTypeString(kp.KeyType),
		Protocols: []string{"entity-core/1.0"}, Timestamp: uint64(time.Now().UnixMilli()),
		HashFormats: protocol.DefaultAdvertisedHashFormats(), KeyTypes: protocol.DefaultAdvertisedKeyTypes()}
}

// nonCanonicalFrame writes env as one §1.6 frame whose envelope map has its
// keys out of ECF order ("root" sorts first), so key order is the frame's only
// fault. An empty included is a second fault (keystone K-29 §5), so an
// envelope with none gets one entity first.
func nonCanonicalFrame(env entity.Envelope) ([]byte, error) {
	if len(env.Included) == 0 {
		var err error
		if env, err = withIncluded(env, "app/42a-filler", []byte{0xf6}); err != nil {
			return nil, err
		}
	}
	rootBytes, err := ecf.Encode(env.Root)
	if err != nil {
		return nil, err
	}
	incBytes, err := ecf.Encode(env.Included)
	if err != nil {
		return nil, err
	}
	nc := append(append([]byte{0xa2, 0x68}, "included"...), incBytes...)
	nc = append(append(append(nc, 0x64), "root"...), rootBytes...)
	var f bytes.Buffer
	if err := wire.WriteFrame(&f, nc); err != nil {
		return nil, err
	}
	return f.Bytes(), nil
}

// sendPipelined sends the authenticate and the frame behind it: in one call,
// so the end of the one and the start of the other share a transport
// message, or in two, so each starts its own.
func (r *rawSession) sendPipelined(auth entity.Envelope, behind []byte, oneMessage bool) error {
	var b bytes.Buffer
	if err := wire.WriteEnvelope(&b, auth); err != nil {
		return err
	}
	if oneMessage {
		return r.sendData(append(b.Bytes(), behind...))
	}
	if err := r.sendData(b.Bytes()); err != nil {
		return err
	}
	return r.sendData(behind)
}

// nextAnswer reads the peer's next frame within d and decodes its status and
// code; ended reports a session that ended (or stayed silent) instead.
func (r *rawSession) nextAnswer(d time.Duration) (st uint, code string, rd types.ExecuteResponseData, ended string) {
	_ = r.conn.SetReadDeadline(time.Now().Add(d))
	env, err := r.readEnvelope()
	if err != nil {
		var ne net.Error
		switch {
		case errors.As(err, &ne) && ne.Timeout():
			return 0, "", rd, fmt.Sprintf("no frame within %s", d)
		case errors.Is(err, io.EOF):
			return 0, "", rd, "the session ended (" + err.Error() + ")"
		}
		return 0, "", rd, "the session ended: " + err.Error()
	}
	st, code, rd, err = extractStatusAndCode(env)
	if err != nil {
		return 0, "", rd, "an undecodable answer: " + err.Error()
	}
	return st, code, rd, ""
}

// runSession42aRows drives -42-A DRAFT 6 §4's rows that no earlier row
// drives: P1-a and P1-b (a §4.11 cause pipelined behind a refused and an
// accepted authenticate), P3-a and P3-b (a renew before establishment with a
// mistyped member, and not canonical), P4-a and P4-b (P1 with the pipelined
// frame taking the input past §4.10(g), in both packagings), P1-c, P1-d and
// P1-e (a size or depth refusal pipelined behind an accepted and a refused
// authenticate), P4-c (an authenticate whose last byte is inside (g) and
// whose unit its binding reads whole ends past it), P7-a (a CLOSE before the
// authenticate gets no byte), and two §4.2 rows beside them: an authenticate
// itself past (g) ends with no byte (keystone K-02b-6), and a second
// authenticate behind a refused first is never answered. Every refused
// authenticate is followed by the responder's CLOSE. P2-a is G1-d,
// P6-a is session_authenticate_bad_signature_401 (arm (e), before
// establishment, and preadmission_refusal asserts (f) over (a1) only), P5-a is
// put_undecodable_expected_hash_names_the_request with the grant-token row's
// name, and P2-b is not drivable from a client that receives the hello before
// it can send.
func runSession42aRows(r *CheckRunner, addr string, declaredMaxPayload int) {
	r.Declare("session_42a_p1a_refused_authenticate_pipelined_defect_unanswered", "ENTITY-CORE-PROTOCOL §4.2, §4.11 as amended by core PROPOSAL-POST-0.8.3.42-A DRAFT 6 P1-a: before establishment an authenticate whose proof signature fails, and pipelined behind it in one transport message a frame that is not canonical ECF → exactly one coded frame, 401 authentication_failed, then the responder's CLOSE; nothing answers the pipelined frame")
	r.Declare("session_42a_p1b_accepted_authenticate_pipelined_defect_answered_on_session", "ENTITY-CORE-PROTOCOL §4.2, §4.11 as amended by core PROPOSAL-POST-0.8.3.42-A DRAFT 6 P1-b: before establishment an accepted authenticate, and pipelined behind it in one transport message a frame that is not canonical ECF → the authenticate's 200 and 400 non_canonical_ecf on the established session (the order on the wire is reported: §6 item 1 leaves it open)")
	r.Declare("session_42a_p3a_preauth_renew_mistyped_member_no_byte", "ENTITY-CORE-PROTOCOL §4.2, §4.7 step 1a as amended by core PROPOSAL-POST-0.8.3.42-A DRAFT 6 P3-a: before establishment a connect:renew whose expires_at is text → the session ends with no byte, never 400 invalid_request (control: the same frame on an established session → 400 invalid_request)")
	r.Declare("session_42a_p3b_preauth_renew_non_canonical_no_byte", "ENTITY-CORE-PROTOCOL §4.2, §4.7 step 1 as amended by core PROPOSAL-POST-0.8.3.42-A DRAFT 6 P3-b: before establishment a connect:renew whose envelope is well-formed and not canonical ECF → the session ends with no byte, never 400 non_canonical_ecf (control: the same bytes on an established session → 400 non_canonical_ecf)")
	r.Declare("session_42a_p4a_accepted_authenticate_pipelined_past_g_answered_on_session", "ENTITY-CORE-PROTOCOL §4.2, §4.10(g) as amended by core PROPOSAL-POST-0.8.3.42-A DRAFT 6 P4-a: before establishment an accepted authenticate, and pipelined behind it a frame carrying 192 KiB that takes the input past (g)'s recommended 64 KiB and is not canonical ECF → the authenticate's 200, then 400 non_canonical_ecf on the established session, never a close with no byte; driven in one transport message and in separate ones (control: an authenticate itself carrying 96 KiB, past (g) → no byte)")
	r.Declare("session_42a_p4b_refused_authenticate_pipelined_past_g_refusal_then_close", "ENTITY-CORE-PROTOCOL §4.2, §4.10(g) as amended by core PROPOSAL-POST-0.8.3.42-A DRAFT 6 P4-b: as P4-a with the authenticate's proof signature failing → 401 authentication_failed, then the responder's CLOSE; nothing answers the pipelined frame, and no close with no byte comes before the refusal; packaged as P4-a, the pipelined 192 KiB outrunning (g) by more than one transport message, and 128 KiB more written after the responder's CLOSE, then the initiator's CLOSE → every byte written before that CLOSE is taken, and the transport ends after it, not reset: the drain is not ended early")
	r.Declare("session_42a_p1c_accepted_authenticate_pipelined_past_a_413_on_session", "ENTITY-CORE-PROTOCOL §4.2, §4.10(a), §4.11 as amended by core PROPOSAL-POST-0.8.3.42-A DRAFT 6 P1-c: before establishment an accepted authenticate, and pipelined behind it in one transport message a frame whose length prefix is one past the declared frame-size bound → the authenticate's 200, then 413 payload_too_large on the established session; never a close with no byte")
	r.Declare("session_42a_p1d_accepted_authenticate_pipelined_past_d_400_on_session", "ENTITY-CORE-PROTOCOL §4.2, §4.10(d), §4.11 as amended by core PROPOSAL-POST-0.8.3.42-A DRAFT 6 P1-d: before establishment an accepted authenticate, and pipelined behind it in one transport message a frame nested one level past the depth bound (65) → the authenticate's 200, then 400 invalid_request on the established session; never a close with no byte")
	r.Declare("session_42a_p1e_refused_authenticate_pipelined_past_a_refusal_then_close", "ENTITY-CORE-PROTOCOL §4.2, §4.10(a) as amended by core PROPOSAL-POST-0.8.3.42-A DRAFT 6 P1-e: as P1-c with the authenticate's proof signature failing → 401 authentication_failed, then the responder's CLOSE; nothing answers the pipelined frame; never a close with no byte before the refusal")
	r.Declare("session_42a_p4c_authenticate_within_g_message_past_g_no_byte", "ENTITY-CORE-PROTOCOL §4.10(g) as amended by core PROPOSAL-POST-0.8.3.42-A DRAFT 6 P4-c: before establishment an honest authenticate, nothing behind it, whose last byte lies within (g)'s 64 KiB and whose unit its binding reads whole (ecs: the transport message and its tag; tls13: the TLS record) ends past it → the transport ends with no byte, never the authenticate's response; ecs and tls13, not applicable over plain (controls: the same authenticate with its message ending 64 bytes inside (g) → 200; an authenticate itself carrying 96 KiB → no byte)")
	r.Declare("session_42a_g_authenticate_past_g_no_byte", "ENTITY-CORE-PROTOCOL §4.2, §4.10(e)–(h) (0.8.4, and core PROPOSAL-POST-0.8.3.42-A DRAFT 6): before establishment an honest authenticate that itself carries 96 KiB, so its own end is past (g)'s 64 KiB and short of (g) plus one transport message → the session ends with no byte: no coded refusal and no CLOSE (keystone K-02b-6)")
	r.Declare("session_42a_refused_authenticate_second_authenticate_unanswered", "ENTITY-CORE-PROTOCOL §4.2 as amended by core PROPOSAL-POST-0.8.3.42-A DRAFT 6: before establishment the responder answers one frame, the session's first authenticate — an authenticate that is not canonical ECF, and pipelined behind it in one transport message an honest authenticate → exactly one coded frame, 400 non_canonical_ecf, then the responder's CLOSE; the second authenticate is never answered")
	r.Declare("session_42a_p7a_preauth_close_no_byte", "ENTITY-CORE-PROTOCOL §4.2 as amended by core PROPOSAL-POST-0.8.3.42-A DRAFT 6 P7-a: before establishment, after the responder's first frame, a CLOSE and nothing else → the transport ends with no byte; never a CLOSE in reply")

	// session runs one fresh session: an authenticate (its proof signed by
	// another key when refused) and, behind it, the frame behind builds.
	// writeErr is a write that failed after the authenticate was sent: a
	// responder that refuses, or ends the session, may reset the transport
	// while the pipelined bytes are still being written. It is not the
	// answer; what was sent back is, and the error is reported beside it.
	type piped struct {
		rs       *rawSession
		writeErr error
	}
	session := func(refused, oneMessage bool, behind func(remote crypto.PeerID) ([]byte, error)) (piped, error) {
		rs, err := dialRawSession(addr)
		if err != nil {
			return piped{}, err
		}
		sh, err := rs.helloAndProof()
		if err != nil {
			rs.close()
			return piped{}, err
		}
		kp, _ := crypto.Generate()
		signer := kp
		if refused {
			signer, _ = crypto.Generate()
		}
		auth, err := sessionAuthEnvelope(sh.PeerID, p42aAD(kp), types.SessionRoleInitiator, string(kp.PeerID()), rs.ch.Name, rs.binding[:], signer)
		var tail []byte
		if err == nil {
			tail, err = behind(sh.PeerID)
		}
		if err != nil {
			rs.close()
			return piped{}, err
		}
		return piped{rs: rs, writeErr: rs.sendPipelined(auth, tail, oneMessage)}, nil
	}
	// The renews here carry a frame-level defect (not canonical, nested past
	// (d), past (g), a mistyped root member), which §4.7 refuses before any
	// handler reads the frame, so they stay unsigned: -E E1's proof is read
	// only once the frame reaches connect:renew, and none of these does.
	ncRenew := func(remote crypto.PeerID) ([]byte, error) {
		env, err := unsignedRenewEnvelope()
		if err != nil {
			return nil, err
		}
		return nonCanonicalFrame(env)
	}
	ncRenewPastG := func(remote crypto.PeerID) ([]byte, error) {
		env, err := unsignedRenewEnvelope()
		if err != nil {
			return nil, err
		}
		pad, err := cbor.Marshal(make([]byte, p42aPad))
		if err != nil {
			return nil, err
		}
		if env, err = withIncluded(env, "app/42a-p4-pad", pad); err != nil {
			return nil, err
		}
		return nonCanonicalFrame(env)
	}
	packaging := map[bool]string{true: "one transport message", false: "separate transport messages"}

	// accepted is P1-b's, P1-c's, P1-d's and P4-a's judgment: both answers
	// arrive, the authenticate's 200 and the pipelined frame's wantSt/wantCode
	// on the established session.
	accepted := func(p piped, what string, wantSt uint, wantCode string) (order string, fail string) {
		defer p.rs.close()
		if p.writeErr != nil {
			what += fmt.Sprintf(" (a write failed: %v)", p.writeErr)
		}
		refusal := fmt.Sprintf("%d %s", wantSt, wantCode)
		var got []string
		sawAuth, sawRefusal := false, false
		for len(got) < 2 {
			st, code, _, ended := p.rs.nextAnswer(10 * time.Second)
			if ended != "" {
				return "", fmt.Sprintf("%s: after %v, %s; want the authenticate's 200 and %s on the established session (%s)", what, got, ended, refusal, p42aRef)
			}
			switch {
			case st == 200: // only the authenticate can be answered 200 here
				sawAuth = true
				got = append(got, "authenticate 200")
			case st == wantSt && code == wantCode:
				sawRefusal = true
				got = append(got, refusal)
			default:
				return "", fmt.Sprintf("%s: after %v, answered %d/%q; want the authenticate's 200 and %s (%s)", what, got, st, code, refusal, p42aRef)
			}
		}
		if !sawAuth || !sawRefusal {
			return "", fmt.Sprintf("%s: answered %v; want one authenticate 200 and one %s (%s)", what, got, refusal, p42aRef)
		}
		return got[0] + " first", ""
	}
	// refusedThenClose is P1-a's, P1-e's and P4-b's: the refusal, then the
	// responder's CLOSE, with no frame between them.
	refusedThenCloseOpen := func(p piped, what string) string {
		if p.writeErr != nil {
			what += fmt.Sprintf(" (a write failed: %v)", p.writeErr)
		}
		st, code, _, ended := p.rs.nextAnswer(10 * time.Second)
		if ended != "" {
			return fmt.Sprintf("%s: %s before any answer; want 401 authentication_failed before the close (%s)", what, ended, p42aRef)
		}
		if st != 401 || code != "authentication_failed" {
			return fmt.Sprintf("%s: the authenticate answered %d/%q; want 401 authentication_failed (%s)", what, st, code, p42aRef)
		}
		if ok, why := p.rs.endsWithClose(5 * time.Second); !ok {
			return fmt.Sprintf("%s: after the refusal, %s; a refused authenticate is answered, then the responder sends CLOSE, and the frame pipelined behind it is discarded unanswered (%s)", what, why, p42aRef)
		}
		return ""
	}
	refusedThenClose := func(p piped, what string) string {
		defer p.rs.close()
		return refusedThenCloseOpen(p, what)
	}
	// drainsToOurClose is P4-b's teeth (keystone K-02c-4): after the
	// responder's CLOSE the initiator keeps writing, past (g) plus one unit
	// again, then sends its own CLOSE. A drain that ended early closed with
	// input unread, and the kernel turns that into a reset the initiator's
	// writes or read see. A drain that ended early with nothing left unread
	// is not visible from here, and the pass says so.
	drainsToOurClose := func(p piped, what string) string {
		if p.writeErr != nil {
			return fmt.Sprintf("%s: a write failed before the initiator's CLOSE (%v); the drain takes every byte written before that CLOSE (%s)", what, p.writeErr, p42aRef)
		}
		if why := refusedThenCloseOpen(p, what); why != "" {
			return why
		}
		if err := p.rs.sendData(make([]byte, p42aDrainMore)); err != nil {
			return fmt.Sprintf("%s: after the responder's CLOSE, writing %d KiB more failed (%v); the drain lasts to the initiator's CLOSE (%s)", what, p42aDrainMore>>10, err, p42aRef)
		}
		if err := p.rs.sendClose(); err != nil {
			return fmt.Sprintf("%s: sending the initiator's CLOSE failed (%v); the drain lasts to it (%s)", what, err, p42aRef)
		}
		sentClose := time.Now()
		_ = p.rs.conn.SetReadDeadline(sentClose.Add(10 * time.Second))
		var b [512]byte
		for {
			n, err := p.rs.conn.Read(b[:])
			if n > 0 {
				return fmt.Sprintf("%s: the responder sent %d byte(s) after its CLOSE (%s)", what, n, p42aRef)
			}
			if err == nil {
				continue
			}
			var ne net.Error
			switch {
			case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
				return ""
			case errors.As(err, &ne) && ne.Timeout():
				return fmt.Sprintf("%s: the transport stayed open 10s after the initiator's CLOSE; the drain ends at it (%s)", what, p42aRef)
			case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE):
				return fmt.Sprintf("%s: the transport was reset (%v): the responder closed with input unread, so its drain ended before the initiator's CLOSE (%s)", what, err, p42aRef)
			}
			return fmt.Sprintf("%s: the transport ended with %v after the initiator's CLOSE, not a clean end (%s)", what, err, p42aRef)
		}
	}

	r.Run("session_42a_p1a_refused_authenticate_pipelined_defect_unanswered", func() CheckOutcome {
		p, err := session(true, true, ncRenew)
		if err != nil {
			return FailCheck(err.Error())
		}
		if why := refusedThenClose(p, "a refused authenticate with a non-canonical renew behind it"); why != "" {
			return FailCheck(why)
		}
		return PassCheck("401 authentication_failed, then the responder's CLOSE; the non-canonical frame behind it was never answered")
	})
	r.Run("session_42a_p1b_accepted_authenticate_pipelined_defect_answered_on_session", func() CheckOutcome {
		p, err := session(false, true, ncRenew)
		if err != nil {
			return FailCheck(err.Error())
		}
		order, why := accepted(p, "an accepted authenticate with a non-canonical renew behind it", 400, "non_canonical_ecf")
		if why != "" {
			return FailCheck(why)
		}
		return PassCheck("the authenticate's 200 and 400 non_canonical_ecf on the established session (" + order + ")")
	})

	// preauthAndControl sends frame before establishment and requires no
	// byte; the control sends it on an established session and requires the
	// code the order yields there.
	preauthAndControl := func(frame func(remote crypto.PeerID) ([]byte, error), wantCode, what string) CheckOutcome {
		rs, _, sh, err := establishedRaw(addr)
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		f, err := frame(sh.PeerID)
		if err == nil {
			err = rs.sendData(f)
		}
		if err != nil {
			rs.close()
			return FailCheck("control: " + err.Error())
		}
		st, code, _, ended := rs.nextAnswer(10 * time.Second)
		rs.close()
		if ended != "" || st != 400 || code != wantCode {
			return FailCheck(fmt.Sprintf("control: %s on an established session answered %d/%q (%s), want 400 %s — the control failed, so the row is not driven", what, st, code, ended, wantCode))
		}
		rs, err = dialRawSession(addr)
		if err != nil {
			return FailCheck(err.Error())
		}
		defer rs.close()
		if sh, err = rs.helloAndProof(); err != nil {
			return FailCheck(err.Error())
		}
		f, err = frame(sh.PeerID)
		if err == nil {
			err = rs.sendData(f)
		}
		if err != nil {
			return FailCheck(err.Error())
		}
		if ok, why := rs.endsWithNoByte(5 * time.Second); !ok {
			return FailCheck(fmt.Sprintf("%s before establishment: %s; want the session to end with no byte, never 400 %s (%s)", what, why, wantCode, p42aRef))
		}
		return PassCheck(fmt.Sprintf("%s: no byte before establishment (control: 400 %s on an established session)", what, wantCode))
	}
	r.Run("session_42a_p3a_preauth_renew_mistyped_member_no_byte", func() CheckOutcome {
		return preauthAndControl(func(remote crypto.PeerID) ([]byte, error) {
			env, err := unsignedRenewEnvelope()
			if err == nil {
				env, err = withRootMember(env, "expires_at", "soon")
			}
			if err != nil {
				return nil, err
			}
			var b bytes.Buffer
			err = wire.WriteEnvelope(&b, env)
			return b.Bytes(), err
		}, "invalid_request", "a connect:renew whose expires_at is text")
	})
	r.Run("session_42a_p3b_preauth_renew_non_canonical_no_byte", func() CheckOutcome {
		return preauthAndControl(ncRenew, "non_canonical_ecf", "a connect:renew whose envelope is not canonical")
	})

	// pastGNoByte is K-02b-6's input and P4's control: an honest authenticate
	// that itself ends past (g) ends the session with no byte. A peer that
	// answers it has no (g) at or below these bytes; one that sends a CLOSE
	// breaks §4.10(e)–(h)'s "close with no byte".
	pastGNoByte := func() (bool, string) {
		rs, err := dialRawSession(addr)
		if err != nil {
			return false, err.Error()
		}
		defer rs.close()
		sh, err := rs.helloAndProof()
		if err != nil {
			return false, err.Error()
		}
		kp, _ := crypto.Generate()
		big, err := sessionAuthEnvelope(sh.PeerID, p42aAD(kp), types.SessionRoleInitiator, string(kp.PeerID()), rs.ch.Name, rs.binding[:], kp)
		if err == nil {
			var pad []byte
			if pad, err = cbor.Marshal(make([]byte, p42aControlPad)); err == nil {
				big, err = withIncluded(big, "app/42a-p4-control", pad)
			}
		}
		if err != nil {
			return false, err.Error()
		}
		// A responder that ends the session at its bound may reset the
		// transport while the rest is still being written: that write error
		// is the answer arriving, so what was sent back is what is judged.
		_ = rs.sendFrame(big)
		if ok, why := rs.endsWithNoByte(5 * time.Second); !ok {
			return false, fmt.Sprintf("an authenticate carrying %d KiB itself, before establishment: %s; want no byte (§4.10(g))", p42aControlPad>>10, why)
		}
		return true, ""
	}

	padApplies := declaredMaxPayload <= 0 || declaredMaxPayload > p42aPad+4096
	notApplicable := fmt.Sprintf("not applicable: the declared frame-size bound (%d) does not admit a frame carrying %d KiB", declaredMaxPayload, p42aPad>>10)
	r.Run("session_42a_p4a_accepted_authenticate_pipelined_past_g_answered_on_session", func() CheckOutcome {
		if !padApplies {
			return PassCheck(notApplicable)
		}
		var orders []string
		for _, one := range []bool{true, false} {
			p, err := session(false, one, ncRenewPastG)
			if err != nil {
				return FailCheck(packaging[one] + ": " + err.Error())
			}
			order, why := accepted(p, packaging[one], 400, "non_canonical_ecf")
			if why != "" {
				return FailCheck(why)
			}
			orders = append(orders, packaging[one]+": "+order)
		}
		// The arms pass; the control says whether they ran past the bound.
		if ok, why := pastGNoByte(); !ok {
			return FailCheck(fmt.Sprintf("both packagings answered as P4-a requires (%s; %s), but the control failed: %s — so the row is not driven past (g)", orders[0], orders[1], why))
		}
		return PassCheck(fmt.Sprintf("the authenticate's 200, then 400 non_canonical_ecf past (g), in both packagings (%s; %s); control: an authenticate carrying %d KiB itself → no byte", orders[0], orders[1], p42aControlPad>>10))
	})
	r.Run("session_42a_p4b_refused_authenticate_pipelined_past_g_refusal_then_close", func() CheckOutcome {
		if !padApplies {
			return PassCheck(notApplicable)
		}
		for _, one := range []bool{true, false} {
			p, err := session(true, one, ncRenewPastG)
			if err != nil {
				return FailCheck(packaging[one] + ": " + err.Error())
			}
			if why := drainsToOurClose(p, packaging[one]); why != "" {
				p.rs.close()
				return FailCheck(why)
			}
			p.rs.close()
		}
		return PassCheck(fmt.Sprintf("401 authentication_failed, then the responder's CLOSE, in both packagings; the frame past (g) behind it was never answered; %d KiB more after that CLOSE, then the initiator's CLOSE → every byte taken and the transport ended, not reset (a drain that ended early with nothing left unread is not visible from here)", p42aDrainMore>>10))
	})

	r.Run("session_42a_g_authenticate_past_g_no_byte", func() CheckOutcome {
		if ok, why := pastGNoByte(); !ok {
			return FailCheck(why + " (" + p42aRef + ")")
		}
		return PassCheck(fmt.Sprintf("an authenticate carrying %d KiB itself, past (g) → no byte, no CLOSE", p42aControlPad>>10))
	})

	// P1-c, P1-d, P1-e: a size or depth refusal pipelined behind the
	// authenticate. Past (a) only the length prefix is sent: the frame is
	// refused at it, before its body is read.
	maxPayload := declaredMaxPayload
	if maxPayload <= 0 {
		maxPayload = defaultDeclaredMaxPayload
	}
	pastA := func(crypto.PeerID) ([]byte, error) {
		var prefix [4]byte
		binary.BigEndian.PutUint32(prefix[:], uint32(maxPayload)+1)
		return prefix[:], nil
	}
	pastD := func(remote crypto.PeerID) ([]byte, error) {
		env, err := unsignedRenewEnvelope()
		if err == nil {
			// envelope map → included map → entity map → data: g1dDepth-3 arrays.
			env, err = withIncluded(env, "app/42a-p1d-depth", append(bytes.Repeat([]byte{0x81}, g1dDepth-3), 0xf6))
		}
		if err != nil {
			return nil, err
		}
		var b bytes.Buffer
		err = wire.WriteEnvelope(&b, env)
		return b.Bytes(), err
	}
	r.Run("session_42a_p1c_accepted_authenticate_pipelined_past_a_413_on_session", func() CheckOutcome {
		p, err := session(false, true, pastA)
		if err != nil {
			return FailCheck(err.Error())
		}
		order, why := accepted(p, fmt.Sprintf("an accepted authenticate with a frame of %d bytes, one past the declared bound, behind it", maxPayload+1), 413, "payload_too_large")
		if why != "" {
			return FailCheck(why)
		}
		return PassCheck("the authenticate's 200 and 413 payload_too_large on the established session (" + order + ")")
	})
	r.Run("session_42a_p1d_accepted_authenticate_pipelined_past_d_400_on_session", func() CheckOutcome {
		p, err := session(false, true, pastD)
		if err != nil {
			return FailCheck(err.Error())
		}
		order, why := accepted(p, fmt.Sprintf("an accepted authenticate with a frame %d levels deep behind it", g1dDepth), 400, "invalid_request")
		if why != "" {
			return FailCheck(why)
		}
		return PassCheck("the authenticate's 200 and 400 invalid_request on the established session (" + order + ")")
	})
	r.Run("session_42a_p1e_refused_authenticate_pipelined_past_a_refusal_then_close", func() CheckOutcome {
		p, err := session(true, true, pastA)
		if err != nil {
			return FailCheck(err.Error())
		}
		if why := refusedThenClose(p, "a refused authenticate with a frame past the declared bound behind it"); why != "" {
			return FailCheck(why)
		}
		return PassCheck("401 authentication_failed, then the responder's CLOSE; the frame past (a) behind it was never answered")
	})

	// P4-c: the authenticate's last byte inside (g), its message's end past it.
	r.Run("session_42a_p4c_authenticate_within_g_message_past_g_no_byte", func() CheckOutcome {
		if _, after, ok := p42aOverhead(Channel); !ok || after == 0 {
			return PassCheck(fmt.Sprintf("not applicable: the %s binding's transport message carries no byte after its body", Channel))
		}
		run := func(end int64) (lastByte int64, rs *rawSession, err error) {
			if rs, err = dialRawSession(addr); err != nil {
				return 0, nil, err
			}
			sh, err := rs.helloAndProof()
			if err == nil {
				lastByte, err = rs.authenticateEndingAt(sh.PeerID, end)
			}
			if err != nil {
				rs.close()
				return 0, nil, err
			}
			return lastByte, rs, nil
		}
		// Control, low: the message ends 64 bytes inside (g), so the peer's
		// (g) is not below what this row assumes.
		lowEnd := int64(p42aG - 64)
		_, rs, err := run(lowEnd)
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		st, code, _, ended := rs.nextAnswer(10 * time.Second)
		rs.close()
		if ended != "" || st != 200 {
			return FailCheck(fmt.Sprintf("control: an honest authenticate whose message ends at byte %d, inside (g)'s %d, answered %d/%q (%s); want 200 — the peer's (g) is not the assumed %d, so the row is not driven", lowEnd, p42aG, st, code, ended, p42aG))
		}
		// Control, high: an authenticate itself past (g) ends with no byte.
		if ok, why := pastGNoByte(); !ok {
			return FailCheck("control: " + why + " — the peer's (g) is not the assumed value, so the row is not driven")
		}
		_, after, _ := p42aOverhead(Channel)
		end := int64(p42aG) + after - 2
		last, rs, err := run(end)
		if err != nil {
			return FailCheck(err.Error())
		}
		defer rs.close()
		if ok, why := rs.endsWithNoByte(5 * time.Second); !ok {
			return FailCheck(fmt.Sprintf("an honest authenticate whose last byte is byte %d, inside (g)'s %d, carried by a transport message ending at byte %d, past it: %s; want no byte — (g) counts through the message carrying the authenticate's last byte (%s)", last, p42aG, end, why, p42aRef))
		}
		return PassCheck(fmt.Sprintf("last byte at %d, message end at %d → no byte (controls: message end at %d → 200; %d KiB authenticate → no byte)", last, end, lowEnd, p42aControlPad>>10))
	})

	// The session's first authenticate is the one frame answered: refused at
	// the receive boundary, the session ends, and an authenticate behind it
	// is discarded.
	r.Run("session_42a_refused_authenticate_second_authenticate_unanswered", func() CheckOutcome {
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
		first, err := sessionAuthEnvelope(sh.PeerID, p42aAD(kp), types.SessionRoleInitiator, string(kp.PeerID()), rs.ch.Name, rs.binding[:], kp)
		var nc []byte
		if err == nil {
			nc, err = nonCanonicalFrame(first)
		}
		var second entity.Envelope
		if err == nil {
			second, err = sessionAuthEnvelope(sh.PeerID, p42aAD(kp), types.SessionRoleInitiator, string(kp.PeerID()), rs.ch.Name, rs.binding[:], kp)
		}
		var b bytes.Buffer
		if err == nil {
			err = wire.WriteEnvelope(&b, second)
		}
		if err != nil {
			return FailCheck(err.Error())
		}
		writeErr := rs.sendData(append(nc, b.Bytes()...))
		what := "a non-canonical authenticate with an honest authenticate behind it"
		if writeErr != nil {
			what += fmt.Sprintf(" (a write failed: %v)", writeErr)
		}
		st, code, _, ended := rs.nextAnswer(10 * time.Second)
		if ended != "" {
			return FailCheck(fmt.Sprintf("%s: %s before any answer; want 400 non_canonical_ecf (%s)", what, ended, p42aRef))
		}
		if st != 400 || code != "non_canonical_ecf" {
			return FailCheck(fmt.Sprintf("%s: the first authenticate answered %d/%q; want 400 non_canonical_ecf (%s)", what, st, code, p42aRef))
		}
		if ok, why := rs.endsWithClose(5 * time.Second); !ok {
			return FailCheck(fmt.Sprintf("%s: after the refusal, %s; the session's first authenticate is the one frame answered, a refused one is followed by the responder's CLOSE, and what follows it is discarded (%s)", what, why, p42aRef))
		}
		return PassCheck("400 non_canonical_ecf, then the responder's CLOSE; the second authenticate was never answered")
	})

	// P7-a: a CLOSE is not a frame, and before the authenticate it gets no
	// byte, a CLOSE in reply included (0.8.4's "anything else", ruled back
	// by DRAFT 6, K-02c-6).
	r.Run("session_42a_p7a_preauth_close_no_byte", func() CheckOutcome {
		rs, err := dialRawSession(addr)
		if err != nil {
			return FailCheck(err.Error())
		}
		defer rs.close()
		if _, err := rs.helloAndProof(); err != nil {
			return FailCheck(err.Error())
		}
		if err := rs.sendClose(); err != nil {
			return FailCheck("sending CLOSE: " + err.Error())
		}
		if ok, why := rs.endsWithNoByte(5 * time.Second); !ok {
			return FailCheck(fmt.Sprintf("a CLOSE before the authenticate: %s; want the transport to end with no byte, never a CLOSE in reply (%s)", why, p42aRef))
		}
		return PassCheck("a CLOSE before the authenticate → the transport ended with no byte, no CLOSE in reply")
	})
}
