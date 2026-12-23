package validate

// A same-identity redial and the token it delivers (arch -27-j K-27a-4).
//
// A stable token across a redial is a property of a granter that takes §4.2's
// reuse MAY ("A granter MAY return a previously minted token only if…"), and
// of nothing else; EXTENSION-NETWORK §6.6's "same grants ⇒ same cap" rests on
// that MAY. A granter that mints fresh is conformant, and by core -F F1 the
// fresh mint revokes nothing: the earlier token stays live until its ttl_ms or
// a revoke. So a redial row asserts stability only once it has seen the peer
// reuse, and otherwise asserts that the earlier token is still admitted.
//
// The shared client adopts the redial's token whenever the two differ, so a
// peer that still revokes on a mint FAILs this row alone, not every category
// after it.

import (
	"context"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/entity"
)

// redialProbePath is published by every peer and covered by every
// connection grant this suite runs under.
const redialProbePath = "system/handler/system/tree"

// AdoptCredential makes from's handshake token this client's own, as Renew
// does with a renewed one. from must hold the same identity.
func (c *PeerClient) AdoptCredential(from *PeerClient) {
	c.capEntity = from.capEntity
	c.capGrants = from.capGrants
	c.authenticateIncluded = from.authenticateIncluded
}

// judgeRedial judges second, a fresh session under shared's key, against
// first, the token shared held before it. The shared client adopts second's
// token when they differ.
func judgeRedial(ctx context.Context, shared, second *PeerClient, first heldToken, what string) CheckOutcome {
	got := second.CapEntity().ContentHash
	if got.IsZero() {
		return FailCheck(what + ": the redial's handshake delivered no token")
	}
	if got == first.cap.ContentHash {
		return PassCheck(fmt.Sprintf("%s: the redial was handed back the same token (%s), so this granter takes §4.2's reuse MAY", what, got))
	}
	defer shared.AdoptCredential(second)
	st, code, out := useUnder(ctx, second, serverTreeURI(second), redialProbePath, second.CapEntity(), entity.Entity{}, nil)
	if out != nil {
		return *out
	}
	if st < 200 || st >= 300 {
		return FailCheck(fmt.Sprintf("control: %s: the redial's own token answered %d/%q on %s, so the row cannot discriminate", what, st, code, redialProbePath))
	}
	st, code, out = useUnder(ctx, second, serverTreeURI(second), redialProbePath, first.cap, entity.Entity{}, first.included)
	if out != nil {
		return *out
	}
	if st >= 200 && st < 300 {
		return PassCheck(fmt.Sprintf("%s: this granter mints fresh on a redial, and the earlier token is still admitted (-F F1: a mint revokes nothing); the redial's own token is admitted", what))
	}
	return FailCheck(fmt.Sprintf("%s: the redial was delivered a fresh token, and the earlier one, unexpired and unrevoked by any operation, answered %d/%q on %s; -F F1: a mint revokes nothing, so it stays admitted. A stable token is required only of a granter that reuses", what, st, code, redialProbePath))
}

const (
	rowSharedCredential = "shared_credential_live_after_every_category"
	refSharedCredential = "harness integrity (keystone -27-a K-27a-3; arch -27-j): the suite's shared client presents its own handshake token after every category, and no category leaves it 403 capability_revoked. A category that does fails every category after it for a reason none of them tests"
)

// sharedCredentialRevoked presents client's own token after cat. On 403
// capability_revoked it names cat and renews — or, when the renew is refused,
// re-establishes the session — so the next category starts with a live
// token; any other answer is not this guard's to judge.
func sharedCredentialRevoked(ctx context.Context, client *PeerClient, cat string) []string {
	if ctx.Err() != nil || client.CapEntity().ContentHash.IsZero() {
		return nil
	}
	st, code, out := useUnder(ctx, client, serverTreeURI(client), redialProbePath, client.CapEntity(), entity.Entity{}, nil)
	if out != nil || st != 403 || code != "capability_revoked" {
		return nil
	}
	// A renew that is refused (a granter that does not serve one on this
	// session) leaves the guard to re-establish instead.
	if err := client.Renew(ctx); err != nil {
		if rerr := client.Reconnect(ctx); rerr != nil {
			return []string{cat + " (connect:renew after it failed: " + err.Error() + "; and re-establishing failed: " + rerr.Error() + ")"}
		}
	}
	return []string{cat}
}

func sharedCredentialVerdict(revokedBy []string) CheckResult {
	if len(revokedBy) == 0 {
		return pass(catConnectivity, rowSharedCredential, refSharedCredential, "the shared client's own token was live after every category")
	}
	return fail(catConnectivity, rowSharedCredential, refSharedCredential, fmt.Sprintf("the shared client's own token was 403 capability_revoked after: %v", revokedBy))
}
