package validate

import (
	"fmt"
	"strings"
)

// ENTITY-CORE-PROTOCOL §5.2 *Member types judges presence and cardinality*:
// "An absent required member is refused here", 400 invalid_request, before
// the address gate and every step after it. §3.2 declares request_id, uri,
// operation and params with no `optional: true`. The rows so far drove the
// stated minimums (targets: [], request_id: "") and never an absent member
// (keystone -08-e G-K08e-8, reading 0 of its 7 peers refusing one: an absent
// uri reaches the address gate, an absent operation 403 or 501, an absent
// request_id is served as "").
const (
	rowAbsentRequiredMember = "session_member_types_absent_required_member_invalid_request"
	absentRequiredMemberRef = "ENTITY-CORE-PROTOCOL §3.2 (request_id, uri, operation and params are not optional), §5.2 (member types judges presence: an absent required member is 400 invalid_request, the order's first step) — an own request on the session with request_id, uri, operation or params absent, re-signed, is each 400 invalid_request (control: the same request with every member, 200)"
)

func declareAbsentRequiredMemberRow(r *CheckRunner) {
	r.Declare(rowAbsentRequiredMember, absentRequiredMemberRef)
}

func runAbsentRequiredMemberRow(r *CheckRunner, addr string) {
	r.Run(rowAbsentRequiredMember, func() CheckOutcome {
		a, err := newCarriedParty(addr)
		if err != nil {
			return FailCheck("could not establish a session to drive the row: " + err.Error())
		}
		defer a.rs.close()
		control, err := a.ownWith("", nil)
		if err != nil {
			return FailCheck(err.Error())
		}
		if err := expectAnswer(a.rs, control, 200, "", "the request with every member"); err != nil {
			return FailCheck(err.Error() + " — the control failed, so the row is not driven")
		}
		var failed []string
		for _, member := range []string{"request_id", "uri", "operation", "params"} {
			env, err := a.ownWith(member, nil)
			if err != nil {
				return FailCheck(err.Error())
			}
			if err := expectAnswer(a.rs, env, 400, "invalid_request", "no "+member); err != nil {
				failed = append(failed, err.Error())
			}
		}
		if len(failed) > 0 {
			return FailCheck(fmt.Sprintf("%s — an absent required member is refused at member types (%s)", strings.Join(failed, "; "), absentRequiredMemberRef))
		}
		return PassCheck("request_id, uri, operation and params each absent: 400 invalid_request (control 200)")
	})
}
