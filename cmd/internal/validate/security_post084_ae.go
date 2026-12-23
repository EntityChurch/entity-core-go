package validate

// Rows owed by PROPOSAL-POST-0.8.4-A (R4) and PROPOSAL-POST-0.8.4-E (E6),
// each on the request path under a chain the harness delegates from its
// connection cap. Gated on the admit posture, as the -41-C rows are: the
// chain step must pass for validity or scope to be the step that answers.

import (
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/types"
)

const (
	rowR4ResourceNotCovered = "authz_resource_not_covered_403_not_404"
	rowE6EmptyFuture        = "validity_empty_interval_future_not_before_expired"

	r4Ref = "PROPOSAL-POST-0.8.4-A DRAFT 1 R4, ENTITY-CORE-PROTOCOL §6.7 — a capability that covers the resolved handler and the operation but not the resource is answered 403 capability_denied, never the masking 404, whether the path is bound or not"
	e6Ref = "PROPOSAL-POST-0.8.4-E DRAFT 2 E6, ENTITY-CORE-PROTOCOL §5.5 Validity, §5.2 step 4 — the created_at test, then an empty interval (start ≥ end) is capability_expired, then start − S, then end + S: an empty interval whose not_before is still in the future is 403 capability_expired"
)

func declarePost084AERows(r *CheckRunner) {
	r.Declare(rowR4ResourceNotCovered, r4Ref+" — under a chain granting system/tree get on one subtree, get of a bound path outside it (system/type/system/peer) and of an unbound one → 403 capability_denied each; control: an unbound path inside the subtree → 404 (the chain is honored, and admitted it is not found)")
	r.Declare(rowE6EmptyFuture, e6Ref+" — a link with not_before 10 min ahead and expires_at 2 min ahead → 403 capability_expired; control: the same link with expires_at past not_before (a future, non-empty interval) → 403 capability_not_yet_valid")
}

func runPost084AERows(r *CheckRunner, client *PeerClient, admitSkip string) {
	declarePost084AERows(r)
	r.Run(rowR4ResourceNotCovered, func() CheckOutcome {
		if admitSkip != "" {
			return SkipCheck(admitSkip)
		}
		allowed := "system/validate/r4-allowed-" + nonce41c() + "/"
		narrow := validChainCaps(nil, 1)
		narrow[0].grant.Resources = types.CapabilityScope{Include: []string{"/" + string(client.RemotePeerID()) + "/" + allowed + "*"}}
		ch, err := mintSelfChain(client, narrow)
		if err != nil {
			return FailCheck("mint: " + err.Error())
		}
		answer := func(path string) (uint, string, error) {
			env, err := executeWithSelfChain(client, ch, serverTreeURI(client), "get", &types.ResourceTarget{Targets: []string{path}})
			if err != nil {
				return 0, "", err
			}
			st, code, _, err := statusCode(client, env)
			return st, code, err
		}
		st, code, err := answer(allowed + "absent")
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		if st != 404 {
			return FailCheck(fmt.Sprintf("control: get of an unbound path inside the chain's resources answered %d/%q, want 404 — the chain is not honored here, so the row cannot discriminate (%s)", st, code, r4Ref))
		}
		for _, arm := range []struct{ what, path string }{
			{"a bound path outside the chain's resources (" + securityAdmitPath + ")", securityAdmitPath},
			{"an unbound path outside them", "system/validate/r4-outside-" + nonce41c()},
		} {
			st, code, err := answer(arm.path)
			if err != nil {
				return FailCheck(arm.what + ": " + err.Error())
			}
			if st != 403 || code != "capability_denied" {
				return FailCheck(fmt.Sprintf("get of %s, under a chain covering system/tree get: answered %d/%q, want 403/\"capability_denied\" (%s)", arm.what, st, code, r4Ref))
			}
		}
		return PassCheck("outside the chain's resources, a bound and an unbound path → 403/\"capability_denied\" each, never 404; control: inside, unbound → 404")
	})

	r.Run(rowE6EmptyFuture, func() CheckOutcome {
		if admitSkip != "" {
			return SkipCheck(admitSkip)
		}
		// Every instant is inside mintEditedChain's 5-minute expires_at, so
		// the link never outlives its parent and the chain step passes; and
		// not_before is 10 minutes ahead, past every skew a peer may declare
		// below it (S ≤ 300 s), so the interval's start is in the future.
		now := uint64(time.Now().UnixMilli())
		const minute = 60_000
		send := func(notBefore, expiresAt uint64) (uint, string, error) {
			ch, err := mintEditedChain(client, 1, func(_ int, m map[string]any) {
				m["not_before"] = notBefore
				m["expires_at"] = expiresAt
			})
			if err != nil {
				return 0, "", fmt.Errorf("mint: %w", err)
			}
			env, err := executeWithSelfChain(client, ch, serverTreeURI(client), "get", admitResource())
			if err != nil {
				return 0, "", fmt.Errorf("build: %w", err)
			}
			st, code, _, err := statusCode(client, env)
			return st, code, err
		}
		st, code, err := send(now+3*minute+30_000, now+4*minute+30_000)
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		// A control 3.5 min ahead is past S only where S < 210 s; a peer
		// declaring more may admit it. Anything but not_yet_valid there
		// leaves the arm unattributable, and the row says so.
		if st != 403 || code != "capability_not_yet_valid" {
			return FailCheck(fmt.Sprintf("control (not_before 3.5 min ahead, expires_at 1 min after it): answered %d/%q, want 403/\"capability_not_yet_valid\" — the arm cannot be attributed (%s)", st, code, e6Ref))
		}
		st, code, err = send(now+10*minute, now+2*minute)
		if err != nil {
			return FailCheck(err.Error())
		}
		if st != 403 || code != "capability_expired" {
			return FailCheck(fmt.Sprintf("a link whose interval is empty (not_before 10 min ahead, expires_at 2 min ahead) answered %d/%q, want 403/\"capability_expired\" — an empty interval never becomes valid, so it is expired whatever its start (%s)", st, code, e6Ref))
		}
		return PassCheck("an empty interval starting in the future → 403/\"capability_expired\"; control: a future, non-empty interval → 403/\"capability_not_yet_valid\"")
	})
}
