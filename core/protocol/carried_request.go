package protocol

import (
	"fmt"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/types"
)

// IsCarried reports whether an authored request arriving on connState is a
// carried request (carried-request proposal DRAFT 2 §3, the replacement
// §4.2a): its author is not the session's authenticated peer, or the session's
// binding is not secure. Only a session can protect a request, so on a
// connection that is not a session every authored request is carried.
func IsCarried(execData types.ExecuteData, connState *ConnectionState) bool {
	if connState == nil || connState.SessionBinding == nil {
		return true
	}
	return execData.Author != connState.RemoteIdentityHash || !connState.SessionSecure
}

// RequestStructureRefusal is the §3 structure step for an authored request:
// an unprotected request with no expires_at is 400 invalid_request, since the
// expiry is the only bound on its replay and a request the channel cannot
// protect must protect itself. It needs no signature to judge, so it comes
// before the signature (carried-request DRAFT 3 §3, F110).
//
// It applies on every road that is not its author's own session over a secure
// binding: a POST, which is on no session (core §4.2a), and a request an inbox
// admits carried (connState nil, EXTENSION-INBOX §3.2a step 5). Until
// 2026-11-16 every connection with no session binding was exempt, so a POST
// with no expires_at was served (G-16b-1). The exemption is now the library's
// pre-session path alone, marked where it is made (ConnectionState.PreSession),
// until that path is deleted.
func RequestStructureRefusal(execData types.ExecuteData, connState *ConnectionState) (uint, string, string) {
	if execData.ExpiresAt != nil || (connState != nil && connState.PreSession) || !IsCarried(execData, connState) {
		return 0, "", ""
	}
	var why string
	switch {
	case connState == nil:
		why = "it was admitted carried, from an inbox"
	case connState.SessionBinding == nil:
		why = "it is on no session"
	case execData.Author != connState.RemoteIdentityHash:
		why = "its author is not this session's peer"
	default:
		why = fmt.Sprintf("the session's binding %q is not secure", connState.SessionChannel)
	}
	return 400, "invalid_request",
		"an unprotected request must carry expires_at: " + why + " (carried-request DRAFT 3 §3, §4.2a)"
}

// RequestDeadlineRefusal is the §3 deadline step at f with skew s: a request
// at or past expires_at + S is 403 request_expired, judged by §5.5's one
// validity predicate, whatever carried it. It runs immediately after the
// signature step and before the chain (DRAFT 3, F110): expires_at is the
// author's only once the signature says the author wrote it, so a request
// both forged and expired is a forgery first (401).
func RequestDeadlineRefusal(execData types.ExecuteData, f, s uint64) (uint, string, string) {
	if execData.ExpiresAt == nil || capability.ValidityAt(0, execData.ExpiresAt, f, s) != capability.PastEnd {
		return 0, "", ""
	}
	return 403, "request_expired",
		fmt.Sprintf("request expired: expires_at %d + S %d ≤ now %d (carried-request DRAFT 3 §3)", *execData.ExpiresAt, s, f)
}

// refusal is a step's verdict carried out of verification as an error, so a
// step placed inside verifyRequest keeps its own status and code.
type stepRefusal struct {
	status        uint
	code, message string
}

func (r *stepRefusal) Error() string { return r.code + ": " + r.message }

// undecodedRoot is an EXECUTE whose root entity did not decode as one. It
// carries the request_id read on its own, when that much could be read
// (carried-request DRAFT 3 §3a, F114).
type undecodedRoot struct {
	requestID string
	cause     error
	// code is the 400's code; empty is invalid_request.
	code string
}

func (u *undecodedRoot) Error() string { return "decode execute: " + u.cause.Error() }
func (u *undecodedRoot) Unwrap() error { return u.cause }

// readRequestID reads request_id alone from a root whose other fields may
// not decode; "" when even that cannot be read.
func readRequestID(root entity.Entity) string {
	var d struct {
		RequestID string `cbor:"request_id"`
	}
	if ecf.Decode(root.Data, &d) != nil {
		return ""
	}
	return d.RequestID
}
