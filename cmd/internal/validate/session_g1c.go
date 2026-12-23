package validate

import (
	"bytes"
	"fmt"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/core/wire"
)

const g1cRef = "PROPOSAL-POST-0.8.3.41-B G1-c (DRAFT 5), §4.11's scope sentence, §3.1 — before establishment only an `authenticate` (by its uri and operation, §4.7 step 1a) that fails a §4.11 cause is answered, a coded 400 invalid_request with no `request`; the same defect on any other frame ends the session with no byte"

// sendWithEnvelopeKey seals env as one frame whose envelope map carries an
// extra key beside root and included: §3.1's closed wrapper fails, and the
// root stays readable.
func (r *rawSession) sendWithEnvelopeKey(env entity.Envelope) error {
	raw, err := ecf.Encode(env)
	if err != nil {
		return err
	}
	var m map[string]cbor.RawMessage
	if err := cbor.Unmarshal(raw, &m); err != nil {
		return err
	}
	m["x"] = cbor.RawMessage{0x01}
	out, err := ecf.Encode(m)
	if err != nil {
		return err
	}
	var b bytes.Buffer
	if err := wire.WriteFrame(&b, out); err != nil {
		return err
	}
	return r.sendData(b.Bytes())
}

// runG1cRow is G1-c: the authenticate arm is answered, coded, with no
// `request`, and the session then ends (a refused authenticate ends it); the
// other arm ends with no byte, no CLOSE.
func runG1cRow(r *CheckRunner, addr string) {
	r.Declare("session_preauth_wrapper_defect_authenticate_400_other_no_byte", "ENTITY-CORE-PROTOCOL §3.1, §4.11 as amended by core PROPOSAL-POST-0.8.3.41-B DRAFT 5 G1 — G1-c: before establishment an authenticate carrying a key in its envelope beside root and included is 400 invalid_request with no request; a connect:renew with the same defect ends the session with no byte")
	r.Run("session_preauth_wrapper_defect_authenticate_400_other_no_byte", func() CheckOutcome {
		rs, err := dialRawSession(addr)
		if err != nil {
			return FailCheck("authenticate arm: " + err.Error())
		}
		sh, err := rs.helloAndProof()
		if err != nil {
			rs.close()
			return FailCheck("authenticate arm: " + err.Error())
		}
		kp, _ := crypto.Generate()
		auth, err := protocol.CreateSessionAuthenticate(kp, sh.PeerID, rs.ch.Name, rs.binding[:], protocol.DefaultAdvertisedHashFormats(), protocol.DefaultAdvertisedKeyTypes(), nil, nil)
		if err == nil {
			err = rs.sendWithEnvelopeKey(auth)
		}
		if err != nil {
			rs.close()
			return FailCheck("authenticate arm: " + err.Error())
		}
		resp, err := rs.readEnvelope()
		if err != nil {
			rs.close()
			return FailCheck(fmt.Sprintf("an authenticate with an extra envelope key got no coded refusal: %v (%s)", err, g1cRef))
		}
		st, code, rd, err := extractStatusAndCode(resp)
		rs.close()
		if err != nil {
			return FailCheck("authenticate arm: decode the answer: " + err.Error())
		}
		if st != 400 || code != "invalid_request" || rd.Request != (hash.Hash{}) {
			return FailCheck(fmt.Sprintf("an authenticate with an extra envelope key answered %d/%q request=%s; want 400/\"invalid_request\" with no request (the boundary refuses before a name is established)", st, code, rd.Request))
		}

		rs, err = dialRawSession(addr)
		if err != nil {
			return FailCheck("other arm: " + err.Error())
		}
		defer rs.close()
		if sh, err = rs.helloAndProof(); err != nil {
			return FailCheck("other arm: " + err.Error())
		}
		// The renew is honest (signed, ZERO_HASH, -E E1) but for the envelope
		// key, so the key is its only defect.
		rkp, _ := crypto.Generate()
		renew, err := preAuthRenew(rs, rkp)
		if err == nil {
			err = rs.sendWithEnvelopeKey(renew)
		}
		if err != nil {
			return FailCheck("other arm: " + err.Error())
		}
		if ok, why := rs.endsWithNoByte(5 * time.Second); !ok {
			return FailCheck(fmt.Sprintf("a connect:renew with the same defect, before establishment: %s; want the session to end with no byte (%s)", why, g1cRef))
		}
		return PassCheck("authenticate with an extra envelope key → 400/\"invalid_request\", no request; a renew with the same defect → no byte")
	})
}

const g1abRef = "PROPOSAL-POST-0.8.3.41-B G1-a, G1-b (DRAFT 5) — before establishment a frame that is not `authenticate`, and a frame whose root is an EXECUTE_RESPONSE, end the session with no byte: no frame and no CLOSE. The landed §4.2 row (session_frame_before_authenticate_ends_session) asks only for no frame"

// runG1abRow drives G1-a (connect:renew, an authored tree:get) and G1-b (an
// EXECUTE_RESPONSE root) before establishment, each in its own session, and
// requires no byte.
func runG1abRow(r *CheckRunner, addr string) {
	r.Declare("session_preauth_non_authenticate_no_byte", "ENTITY-CORE-PROTOCOL §4.2, §4.11 as amended by core PROPOSAL-POST-0.8.3.41-B DRAFT 5 G1 — G1-a, G1-b: before establishment a connect:renew, an authored tree:get and an EXECUTE_RESPONSE root each end the session with no byte, no CLOSE (the landed §4.2 row asks only for no frame)")
	r.Run("session_preauth_non_authenticate_no_byte", func() CheckOutcome {
		arms := []struct {
			name  string
			build func(rs *rawSession, sh protocol.SessionHello) (entity.Envelope, error)
		}{
			// Signed with ZERO_HASH (-E E1): its only defect is the missing
			// establishment.
			{"G1-a connect:renew", func(rs *rawSession, _ protocol.SessionHello) (entity.Envelope, error) {
				kp, _ := crypto.Generate()
				return preAuthRenew(rs, kp)
			}},
			{"G1-a an authored tree:get", func(_ *rawSession, sh protocol.SessionHello) (entity.Envelope, error) {
				return preAuthAuthoredGet(sh.PeerID)
			}},
			{"G1-b an EXECUTE_RESPONSE root", func(*rawSession, protocol.SessionHello) (entity.Envelope, error) {
				resp, err := types.ExecuteResponseData{RequestID: "g1b", Status: 200, Result: cbor.RawMessage{0xf6}}.ToEntity()
				if err != nil {
					return entity.Envelope{}, err
				}
				return entity.NewEnvelope(resp, nil), nil
			}},
		}
		var failed []string
		for _, a := range arms {
			rs, err := dialRawSession(addr)
			if err != nil {
				return FailCheck(a.name + ": " + err.Error())
			}
			sh, err := rs.helloAndProof()
			if err == nil {
				var env entity.Envelope
				if env, err = a.build(rs, sh); err == nil {
					err = rs.sendFrame(env)
				}
			}
			if err != nil {
				rs.close()
				return FailCheck(a.name + ": " + err.Error())
			}
			if ok, why := rs.endsWithNoByte(5 * time.Second); !ok {
				failed = append(failed, a.name+": "+why)
			}
			rs.close()
		}
		if len(failed) > 0 {
			return FailCheck(strings.Join(failed, "; ") + " (" + g1abRef + ")")
		}
		return PassCheck("before establishment, a connect:renew, an authored tree:get and an EXECUTE_RESPONSE root each ended the session with no byte")
	})
}
