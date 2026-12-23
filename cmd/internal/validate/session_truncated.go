package validate

import (
	"bytes"
	"fmt"
	"net"
	"time"

	"go.entitychurch.org/entity-core-go/core/wire"
)

const truncatedRef = "ENTITY-CORE-PROTOCOL §4.11 framing row, §4.0 (arch -08-r §2, conformance CORE-PREADMISSION-REFUSAL-1)"

// runSessionTruncationRows drives §4.11's two truncated-frame arms on an
// established session. Both send the first half of a frame (its length prefix
// promises more), then end it two ways:
//
//	a2-close — the sender's CLOSE: §4.0's malformed message, the session
//	           ends with no byte, a CLOSE in reply included.
//	a2-end   — the transport ends (TCP half-close, no CLOSE): the coded
//	           400 invalid_request, then the close.
//
// Each is the other's control: a peer that answers both alike (go and rust
// mapped both to one error until 2026-12-08) fails one of them.
func runSessionTruncationRows(r *CheckRunner, addr string) {
	r.Declare("session_frame_cut_by_close_no_byte", "ENTITY-CORE-PROTOCOL §4.11 framing row, §4.0 (arch -08-r §2, conformance CORE-PREADMISSION-REFUSAL-1) — a2-close: on an established session, half a frame then the sender's CLOSE → the session ends with no byte (no 400, no CLOSE in reply)")
	r.Declare("session_frame_cut_by_transport_end_invalid_request", "ENTITY-CORE-PROTOCOL §4.11 framing row, §4.0 (arch -08-r §2, conformance CORE-PREADMISSION-REFUSAL-1) — a2-end: on an established session, half a frame then the transport ends with no CLOSE → 400 invalid_request, then the close")

	half := func() ([]byte, error) {
		env, err := unsignedRenewEnvelope()
		if err != nil {
			return nil, err
		}
		var b bytes.Buffer
		if err := wire.WriteEnvelope(&b, env); err != nil {
			return nil, err
		}
		f := b.Bytes()
		return f[:len(f)/2], nil
	}

	r.Run("session_frame_cut_by_close_no_byte", func() CheckOutcome {
		rs, _, _, err := establishedRaw(addr)
		if err != nil {
			return FailCheck("establish: " + err.Error())
		}
		defer rs.close()
		p, err := half()
		if err == nil {
			err = rs.sendData(p)
		}
		if err == nil {
			err = rs.sendClose()
		}
		if err != nil {
			return FailCheck(err.Error())
		}
		if ok, why := rs.endsWithNoByte(5 * time.Second); !ok {
			return FailCheck(fmt.Sprintf("half a frame, then our CLOSE: %s; want the session to end with no byte (%s)", why, truncatedRef))
		}
		return PassCheck("half a frame, then our CLOSE: the session ended with no byte")
	})

	r.Run("session_frame_cut_by_transport_end_invalid_request", func() CheckOutcome {
		rs, _, _, err := establishedRaw(addr)
		if err != nil {
			return FailCheck("establish: " + err.Error())
		}
		defer rs.close()
		p, err := half()
		if err == nil {
			err = rs.sendData(p)
		}
		if err != nil {
			return FailCheck(err.Error())
		}
		tcp, ok := rs.under.(*net.TCPConn)
		if !ok {
			return SkipCheck(fmt.Sprintf("the transport is %T, which cannot end one direction", rs.under))
		}
		if err := tcp.CloseWrite(); err != nil {
			return FailCheck("end the transport's write direction: " + err.Error())
		}
		st, code, _, ended := rs.nextAnswer(10 * time.Second)
		if ended != "" {
			return FailCheck(fmt.Sprintf("half a frame, then the transport ended: %s before any answer; want 400 invalid_request (%s)", ended, truncatedRef))
		}
		if st != 400 || code != "invalid_request" {
			return FailCheck(fmt.Sprintf("half a frame, then the transport ended: answered %d/%q; want 400 invalid_request (%s)", st, code, truncatedRef))
		}
		return PassCheck("half a frame, then the transport ended: 400 invalid_request")
	})
}
