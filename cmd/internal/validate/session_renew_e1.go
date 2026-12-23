package validate

// The rows PROPOSAL-POST-0.8.4-E DRAFT 2 §9 owes for E1 (renew is signed).
// Each drives one renew on a raw session and, where it is a refusal, ends
// with the session's honest renew answered 200: a refused renew changes
// nothing and leaves the session established (§4.6 as -E amends it), and a
// peer that refuses every renew cannot pass.
//
// Not driven: "a ZERO_HASH renewal accepted once". ZERO_HASH passes step 3
// only where the granter has delivered nothing to the renewer's identity, and
// a renew is answered only on an established session, whose authenticate
// delivered a token (§4.4: authenticate returns a grant). The granter keeps
// that record until a fresh mint replaces it (E1 [MUST]), so no wire input
// reaches the accept arm. Its refusal arm — ZERO_HASH named after a token was
// delivered — is session_renew_zero_hash_after_delivery_403_revoked.

import (
	"context"
	"fmt"
	"strings"
	"time"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

const (
	rowRenewSignedAccepted     = "session_renew_signed_accepted"
	rowRenewSecondPresentation = "session_renew_second_presentation_403_revoked"
	rowRenewExpiredReplaces    = "session_renew_expired_replaces_accepted"
	rowRenewZeroAfterDelivery  = "session_renew_zero_hash_after_delivery_403_revoked"
	rowRenewRoleNotRenew       = "session_renew_proof_role_not_renew_401"
	rowRenewOtherBinding       = "session_renew_proof_other_session_binding_401"
	rowRenewUnsigned           = "session_renew_unsigned_401"

	// renewExpiredTTL is the policy entry's ttl_ms for the expired-replaces
	// row: short enough to wait out, long enough to authenticate under.
	renewExpiredTTL = 1_000
	// renewExpiredMaxWait bounds the wait for the token to pass expires_at.
	renewExpiredMaxWait = 5 * time.Second
)

func declareSessionRenewE1(r *CheckRunner) {
	r.Declare(rowRenewSignedAccepted, renewRef+" — a renew signed by the session's identity (proof role \"renew\", this session's binding and channel, declarations the params' hash, authored under the active format), naming the token the authenticate delivered → 200 with a grant naming a token the response carries, freshly minted (Amendment 1: renew always mints)")
	r.Declare(rowRenewSecondPresentation, renewRef+" step 3 — a served renew presented again, the same bytes on the same session → 403 capability_revoked (the token it names is no longer the last delivered); control: the session's renew naming the new token → 200")
	r.Declare(rowRenewExpiredReplaces, renewRef+" step 3 — under a policy entry with ttl_ms 1000, a renew naming the authenticate's token after its expires_at has passed, unrevoked → 200 (expiry is what renew is for; only revocation refuses)")
	r.Declare(rowRenewZeroAfterDelivery, renewRef+" step 3 — after the authenticate delivered a token, a renew naming ZERO_HASH → 403 capability_revoked; control: the session's renew naming the delivered token → 200. (The accept arm, ZERO_HASH where nothing was delivered, has no wire input: every established session was delivered a token)")
	r.Declare(rowRenewRoleNotRenew, renewRef+" step 1 — a renew whose proof's role is \"initiator\" (an authenticate's), \"responder\" or \"authenticate\", otherwise honest → 401 authentication_failed each; control: the same renew with role \"renew\" → 200")
	r.Declare(rowRenewOtherBinding, renewRef+" step 1 — a renew whose proof binds another session's binding value, otherwise honest and signed → 401 authentication_failed; control → 200")
	r.Declare(rowRenewUnsigned, renewRef+" — a typed renew naming the delivered token with no proof → 401 authentication_failed (step 1); the pre-E1 renew (empty primitive/any params, no proof), and the same params under an honest renew proof over them → 400 invalid_request each (Amendment 1 row 3: params that are not a renew are judged at §4.7 step 4, before the proof); control → 200")
}

// renewSession is an established raw session for one E1 row.
func renewSession(addr string) (*rawSession, CheckOutcome, bool) {
	rs, _, _, err := establishedRaw(addr)
	if err != nil {
		return nil, FailCheck("could not establish a session to drive the row: " + err.Error()), false
	}
	if !rs.authed || rs.delivered.IsZero() {
		rs.close()
		return nil, FailCheck("the authenticate's 200 carries no grant naming a token it carries, so there is no token to renew; the row is not driven"), false
	}
	return rs, CheckOutcome{}, true
}

// renewControl is every refusal row's last step: the session's honest renew,
// answered 200. It shows the refusals changed nothing — the session is still
// established and the token they left is still the one the granter last
// delivered.
func renewControl(rs *rawSession, refusals string) CheckOutcome {
	_, st, code, err := rs.renew()
	if err != nil {
		return FailCheck(refusals + "; then the session's honest renew got no answer: " + err.Error() + " — a refused renew leaves the session established (-E E1)")
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("%s; then the session's honest renew answered %d/%q, want 200 — a refused renew changes nothing (-E E1), or the control fails and the row is not driven", refusals, st, code))
	}
	return PassCheck(refusals + "; control: the session's honest renew → 200")
}

// renewRefusal sends env on rs and requires st/code.
func renewRefusal(rs *rawSession, env entity.Envelope, st uint, code, what string) error {
	_, gotSt, gotCode, err := exchange(rs, env)
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	if gotSt != st || gotCode != code {
		return fmt.Errorf("%s: answered %d/%q, want %d/%q (%s)", what, gotSt, gotCode, st, code, renewRef)
	}
	return nil
}

func runSessionRenewE1(r *CheckRunner, addr string, client *PeerClient) {
	r.Run(rowRenewSignedAccepted, func() CheckOutcome {
		rs, out, ok := renewSession(addr)
		if !ok {
			return out
		}
		defer rs.close()
		replaced := rs.delivered
		resp, st, code, err := rs.renew()
		if err != nil {
			return FailCheck("no answer to a signed renew: " + err.Error())
		}
		if st != 200 {
			return FailCheck(fmt.Sprintf("a signed renew naming the delivered token answered %d/%q, want 200 (%s)", st, code, renewRef))
		}
		got, tok, ok := responseGrantToken(resp)
		if !ok {
			return FailCheck("renew answered 200, but its result is not a grant naming a token the response carries")
		}
		if _, err := types.CapabilityTokenDataFromEntity(tok); err != nil {
			return FailCheck("the renewed token does not decode: " + err.Error())
		}
		if got == replaced {
			return FailCheck("renew answered 200 with the token it names as replaced: the same renew would then pass step 3 again; a served renew mints fresh, so the token it names is no longer the last delivered (-E E1, why replaces makes a renew single-use)")
		}
		return PassCheck("a signed renew naming the delivered token → 200, a fresh token the response carries")
	})

	r.Run(rowRenewSecondPresentation, func() CheckOutcome {
		rs, out, ok := renewSession(addr)
		if !ok {
			return out
		}
		defer rs.close()
		env, err := rs.signedRenew()
		if err != nil {
			return FailCheck(err.Error())
		}
		if _, st, code, err := rs.renewExchange(env); err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("the first presentation answered %d/%q (%v), want 200; the row is not driven", st, code, err))
		}
		if err := renewRefusal(rs, env, 403, "capability_revoked", "the same renew presented a second time"); err != nil {
			return FailCheck(err.Error())
		}
		return renewControl(rs, "a served renew presented again → 403 capability_revoked")
	})

	r.Run(rowRenewExpiredReplaces, func() CheckOutcome {
		return probeRenewExpiredReplaces(context.Background(), client, addr)
	})

	r.Run(rowRenewZeroAfterDelivery, func() CheckOutcome {
		rs, out, ok := renewSession(addr)
		if !ok {
			return out
		}
		defer rs.close()
		p := rs.renewParts()
		p.replaces = hash.Hash{}
		env, err := buildRenew(p)
		if err != nil {
			return FailCheck(err.Error())
		}
		if err := renewRefusal(rs, env, 403, "capability_revoked", "a renew naming ZERO_HASH after the authenticate delivered a token"); err != nil {
			return FailCheck(err.Error())
		}
		return renewControl(rs, "ZERO_HASH named after a token was delivered → 403 capability_revoked")
	})

	r.Run(rowRenewRoleNotRenew, func() CheckOutcome {
		rs, out, ok := renewSession(addr)
		if !ok {
			return out
		}
		defer rs.close()
		var seen []string
		for _, role := range []string{types.SessionRoleInitiator, types.SessionRoleResponder, "authenticate"} {
			p := rs.renewParts()
			p.role = role
			env, err := buildRenew(p)
			if err != nil {
				return FailCheck(err.Error())
			}
			if err := renewRefusal(rs, env, 401, "authentication_failed", fmt.Sprintf("a renew whose proof's role is %q", role)); err != nil {
				return FailCheck(err.Error())
			}
			seen = append(seen, fmt.Sprintf("role %q", role))
		}
		return renewControl(rs, strings.Join(seen, ", ")+" → 401 authentication_failed each")
	})

	r.Run(rowRenewOtherBinding, func() CheckOutcome {
		rs, out, ok := renewSession(addr)
		if !ok {
			return out
		}
		defer rs.close()
		other, err := dialRawSession(addr)
		if err != nil {
			return FailCheck("open the other session: " + err.Error())
		}
		otherBinding := other.binding
		other.close()
		if otherBinding == rs.binding {
			return FailCheck("two sessions produced one binding value: the harness cannot drive the row")
		}
		p := rs.renewParts()
		p.binding = otherBinding[:]
		env, err := buildRenew(p)
		if err != nil {
			return FailCheck(err.Error())
		}
		if err := renewRefusal(rs, env, 401, "authentication_failed", "a renew whose proof binds another session's binding value"); err != nil {
			return FailCheck(err.Error() + " — a captured renew is valid on its own session only")
		}
		return renewControl(rs, "a proof over another session's binding → 401 authentication_failed")
	})

	r.Run(rowRenewUnsigned, func() CheckOutcome {
		rs, out, ok := renewSession(addr)
		if !ok {
			return out
		}
		defer rs.close()
		p := rs.renewParts()
		p.proofless = true
		bare, err := buildRenew(p)
		if err != nil {
			return FailCheck(err.Error())
		}
		if err := renewRefusal(rs, bare, 401, "authentication_failed", "a typed renew naming the delivered token, with no proof"); err != nil {
			return FailCheck(err.Error())
		}
		legacy, err := unsignedRenewEnvelope()
		if err != nil {
			return FailCheck(err.Error())
		}
		if err := renewRefusal(rs, legacy, 400, "invalid_request", "the pre-E1 renew (empty primitive/any params, no proof)"); err != nil {
			return FailCheck(err.Error())
		}
		// The same params under an honest proof over them: the proof would
		// pass, so only the params' type is left to refuse, at step 4.
		ed, err := types.ExecuteDataFromEntity(legacy.Root)
		var anyParams entity.Entity
		if err == nil {
			err = ecf.Decode(ed.Params, &anyParams)
		}
		if err != nil {
			return FailCheck("decode the pre-E1 params: " + err.Error())
		}
		p = rs.renewParts()
		p.params = &anyParams
		proved, err := buildRenew(p)
		if err != nil {
			return FailCheck(err.Error())
		}
		if err := renewRefusal(rs, proved, 400, "invalid_request", "primitive/any params under an honest renew proof over them"); err != nil {
			return FailCheck(err.Error() + " — Amendment 1 row 3: §4.7 step 4 judges the params' type before §4.6's proof steps")
		}
		return renewControl(rs, "a typed renew with no proof → 401 authentication_failed; the pre-E1 renew, and its params under an honest proof → 400 invalid_request each")
	})
}

// probeRenewExpiredReplaces is E1 step 3's expiry arm. A policy entry for a
// fresh key sets ttl_ms renewExpiredTTL; the key authenticates on a raw
// session, the probe waits until the delivered token's expires_at has passed
// on its own clock, and the session's renew naming that token is 200.
//
// What it does not distinguish: the wait ends just past expires_at, inside
// the skew S a reader allows (§5.5: valid until end + S, S up to 300 s). A
// granter that refused replaces by the validity predicate with skew would
// still pass. Waiting out S (30 s recommended, up to 300 s) is not done in a
// suite run; the row pins that a token past its expires_at is renewable,
// which is the case renew exists for.
func probeRenewExpiredReplaces(ctx context.Context, client *PeerClient, addr string) CheckOutcome {
	kp, pattern, err := pIdentity()
	if err != nil {
		return FailCheck("generate identity: " + err.Error())
	}
	if err := pConfigure(ctx, client, pattern, pWideGrants(), ptrU64(renewExpiredTTL)); err != nil {
		return FailCheck("configure a policy entry with ttl_ms " + fmt.Sprint(renewExpiredTTL) + " for a fresh key, so the row is not driven: " + err.Error())
	}
	rs, err := dialRawSession(addr)
	if err != nil {
		return FailCheck(err.Error())
	}
	defer rs.close()
	sh, err := rs.helloAndProof()
	if err != nil {
		return FailCheck(err.Error())
	}
	if st, code, err := rs.authenticate(kp, sh.PeerID, nil); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("authenticate under the entry answered %d/%q (%v); the row is not driven", st, code, err))
	}
	_, tok, ok := responseGrantToken(rs.authResp)
	if !ok {
		return FailCheck("the authenticate's 200 carries no grant naming a token it carries; the row is not driven")
	}
	td, err := types.CapabilityTokenDataFromEntity(tok)
	if err != nil {
		return FailCheck("the delivered token does not decode: " + err.Error())
	}
	if td.ExpiresAt == nil {
		return FailCheck(fmt.Sprintf("the delivered token has no expires_at under an entry with ttl_ms %d (§4.4, rev 12 S-6), so it never expires and the row is not driven", renewExpiredTTL))
	}
	wait := time.Until(time.UnixMilli(int64(*td.ExpiresAt)).Add(250 * time.Millisecond))
	if wait > renewExpiredMaxWait {
		return FailCheck(fmt.Sprintf("the delivered token expires %s from now under an entry with ttl_ms %d; the row waits at most %s, so it is not driven", wait.Truncate(time.Millisecond), renewExpiredTTL, renewExpiredMaxWait))
	}
	if wait > 0 {
		time.Sleep(wait)
	}
	_, st, code, err := rs.renew()
	if err != nil {
		return FailCheck("no answer to the renew naming the expired token: " + err.Error())
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("a renew naming the delivered token, past its expires_at and unrevoked, answered %d/%q, want 200 — expiry is what renew is for, and step 3 refuses only revocation (%s)", st, code, renewRef))
	}
	return PassCheck(fmt.Sprintf("a renew naming the delivered token %s past its expires_at (ttl_ms %d), unrevoked → 200 (within the reader's skew; see the row's note)", (-time.Until(time.UnixMilli(int64(*td.ExpiresAt)))).Truncate(time.Millisecond), renewExpiredTTL))
}
