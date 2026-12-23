package validate

// A same-identity redial and the token it delivers (arch -27-j K-27a-4).
//
// A stable token across a redial is a property of a granter that takes §4.2's
// reuse MAY ("A granter MAY return a previously minted token only if…"), and
// of nothing else; EXTENSION-NETWORK §6.6's "same grants ⇒ same cap" rests on
// that MAY. A granter that mints fresh is conformant, and by -P (0.8.3.38)
// it revokes the token the fresh one replaces. So a redial row asserts
// stability only once it has seen the peer reuse, and otherwise asserts that
// the prior token is now 403 capability_revoked.
//
// A redial under the shared client's key can revoke the shared client's own
// token, so the shared client adopts the redial's token whenever the two
// differ: the categories after this one keep a live credential.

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
	c.deliveredToken = from.deliveredToken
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
	if st == 403 && code == "capability_revoked" {
		return PassCheck(fmt.Sprintf("%s: this granter mints fresh on a redial, and the token it replaced is 403 capability_revoked (§4.2, -P); the redial's own token is admitted", what))
	}
	return FailCheck(fmt.Sprintf("%s: the redial was delivered a fresh token, and the one it replaced, unexpired, answered %d/%q on %s; a granter that mints fresh revokes the token it replaces (§4.2, 0.8.3.38), so it is 403 capability_revoked. A stable token is required only of a granter that reuses", what, st, code, redialProbePath))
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
	// A renew names the token it replaces and is refused 403 when a marker
	// revokes it (-E E1 step 3): a session whose token was revoked
	// re-establishes, so the guard does too when the renew is refused.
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
