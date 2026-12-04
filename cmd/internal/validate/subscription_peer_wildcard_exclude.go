package validate

import (
	"context"
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// rowPeerWildcardExcludeSubscribe — core -M Amendment 1 (after_peer("/*") is
// "*"), check CORE-OVERLAP-ROOT-WILDCARD, driven at subscribe, where a pattern
// target meets a grant exclude (arch -24-d §1a).
//
// The hole, read in py's source: a matcher that takes the one-segment peer
// wildcard "/*" to the empty rest compares "" with an exclude's "secret/*",
// calls them disjoint, and skips the exclude. A grant of "/*" except
// "/*/secret/*" then admits a subscription to "/*", and the subscriber is
// notified of every write under the excluded subtree.
//
// The rule (§5.2 check_resource_scope, pattern arm): a pattern target that
// overlaps a grant exclude no caller exclude covers is refused. So:
//
//	A  control: a root of "/*" with no exclude subscribes to "/*"       → 200
//	C  control: the excluding root, the target carrying the caller
//	   exclude "/*/secret/*"                                            → 200
//	B  the excluding root, no caller exclude                            → 403
//
// A proves the grant can reach "/*" at all and C that the excluding grant is
// not dead, so B's 403 is the overlap and nothing else. Either control
// refused is a WARN, never a pass. B answering 200 is the FAIL.
//
// Why a root the peer signs. A grant of "/*" can be neither delegated from
// this client's "/*/*" connection cap nor configured by it: §5.6
// pattern_covers is matches_pattern, and matches_pattern("/*", "/*/*") is
// false. The row signs with the peer's on-disk key, as the multisig accept
// rows do, and records the root as issued (-K). And why no delivery is
// asserted: a notification's uri is disclosed under the handler's serve
// bound, which for the same reason does not cover "/*", so a delivery under
// a "/*" subscription carries no uri and cannot be attributed.
const rowPeerWildcardExcludeSubscribe = "peer_wildcard_exclude_subscribe"

const pwxDeclaration = "ENTITY-CORE-PROTOCOL §5.2 check_resource_scope (pattern arm), as amended by core PROPOSAL-POST-0.8.3.33-M (its first amendment: after_peer of the root wildcard is the whole rest; check CORE-OVERLAP-ROOT-WILDCARD): under a grant of `/*` except `/*/secret/*`, a subscribe to the pattern `/*` is refused 403; with the caller exclude `/*/secret/*` it is admitted. Control: the grant without the exclude subscribes to `/*`"

func runPeerWildcardExcludeSubscribe(ctx context.Context, client *PeerClient, r *CheckRunner) {
	r.Run(rowPeerWildcardExcludeSubscribe, func() CheckOutcome {
		remote := string(client.RemotePeerID())
		peerKP, _, err := crypto.LookupKeypairByPeerID(remote)
		if err != nil {
			return SkipCheck("a grant of `/*` exists only as a root the peer signs, and the peer's key is not on disk (ephemeral peer; start it with peer-manager --name): " + err.Error())
		}
		peerIdent, err := peerKP.IdentityEntity()
		if err != nil {
			return FailCheck("peer identity: " + err.Error())
		}

		sign := func(kp crypto.Keypair, signer hash.Hash, d types.CapabilityTokenData) (entity.Entity, entity.Entity, error) {
			ent, err := d.ToEntity()
			if err != nil {
				return entity.Entity{}, entity.Entity{}, err
			}
			sig, err := types.SignatureData{Target: ent.ContentHash, Signer: signer, Signature: kp.Sign(ent.ContentHash.Bytes())}.ToEntity()
			return ent, sig, err
		}
		expires := uint64(time.Now().Add(5 * time.Minute).UnixMilli())

		var subs []string
		defer func() {
			for _, id := range subs {
				_, _, _ = client.Unsubscribe(ctx, id)
			}
		}()

		// subscribeUnder mints a root the peer signs over subscribe on "/*"
		// (with exclude, if any) and inbox receive, connects as its grantee,
		// and subscribes to target under it. The deliver token is the
		// grantee's leaf of that root: rooted at the inbox's peer, granted
		// to it, the subscriber in the chain (deliver-token DRAFT 2).
		subscribeUnder := func(exclude []string, target types.ResourceTarget, inbox string) (uint, string, error) {
			kp, err := crypto.Generate()
			if err != nil {
				return 0, "", err
			}
			ident, err := kp.IdentityEntity()
			if err != nil {
				return 0, "", err
			}
			root, rootSig, err := sign(peerKP, peerIdent.ContentHash, types.CapabilityTokenData{
				Grants: []types.GrantEntry{
					{
						Handlers:   types.CapabilityScope{Include: []string{"system/subscription"}},
						Resources:  types.CapabilityScope{Include: []string{"/*"}, Exclude: exclude},
						Operations: types.CapabilityScope{Include: []string{"subscribe"}},
					},
					{
						Handlers:   types.CapabilityScope{Include: []string{"system/inbox"}},
						Resources:  types.CapabilityScope{Include: []string{"/" + remote + "/system/inbox/*"}},
						Operations: types.CapabilityScope{Include: []string{"receive"}},
					},
				},
				Granter:   types.SingleSigGranter(peerIdent.ContentHash),
				Grantee:   ident.ContentHash,
				CreatedAt: uint64(time.Now().UnixMilli()),
				ExpiresAt: &expires,
			})
			if err != nil {
				return 0, "", err
			}
			if _, err := client.recordWriter().TreePut(ctx, capability.IssuancePathFor(root.ContentHash), root); err != nil {
				return 0, "", fmt.Errorf("record the root as issued: %w", err)
			}
			c, err := connectAsKeypair(ctx, client.Addr(), kp)
			if err != nil {
				return 0, "", err
			}
			defer c.Close()

			rootHash := root.ContentHash
			token, tokenSig, err := sign(kp, ident.ContentHash, types.CapabilityTokenData{
				Grants: []types.GrantEntry{{
					Handlers:   types.CapabilityScope{Include: []string{"system/inbox"}},
					Resources:  types.CapabilityScope{Include: []string{"/" + remote + "/" + inbox}},
					Operations: types.CapabilityScope{Include: []string{"receive"}},
				}},
				Granter:   types.SingleSigGranter(ident.ContentHash),
				Grantee:   peerIdent.ContentHash,
				Parent:    &rootHash,
				CreatedAt: uint64(time.Now().UnixMilli()),
				ExpiresAt: &expires,
			})
			if err != nil {
				return 0, "", err
			}
			maxEvents := uint64(1)
			params, err := types.SubscriptionRequestData{
				Events:       []string{"deleted"},
				DeliverTo:    types.DeliverySpec{URI: inbox, Operation: "receive"},
				DeliverToken: token.ContentHash,
				Limits:       &types.SubscriptionLimitsData{MaxEvents: &maxEvents},
			}.ToEntity()
			if err != nil {
				return 0, "", err
			}
			extras := map[hash.Hash]entity.Entity{
				token.ContentHash: token, tokenSig.ContentHash: tokenSig,
				ident.ContentHash: ident, peerIdent.ContentHash: peerIdent,
			}
			env, _, err := c.SendExecuteWithCap(ctx, fmt.Sprintf("entity://%s/system/subscription", remote),
				"subscribe", params, &target, root, rootSig, extras)
			if err != nil {
				return 0, "", err
			}
			st, code, resp, err := extractStatusAndCode(env)
			if err != nil || st != 200 {
				return st, code, err
			}
			var res entity.Entity
			if ecf.Decode(resp.Result, &res) == nil {
				if sd, err := types.SubscriptionDataFromEntity(res); err == nil {
					subs = append(subs, sd.SubscriptionID)
				}
			}
			return st, code, nil
		}

		excl := []string{"/*/secret/*"}
		stA, codeA, err := subscribeUnder(nil, types.ResourceTarget{Targets: []string{"/*"}}, "system/inbox/validate-pwx-a")
		if err != nil {
			return FailCheck("control A: " + err.Error())
		}
		if stA != 200 {
			return WarnCheck(fmt.Sprintf("PWX INCONCLUSIVE: a root of `/*` with no exclude could not subscribe to `/*` (status=%d code=%q), so a refusal under the exclude is unattributable", stA, codeA))
		}
		stC, codeC, err := subscribeUnder(excl, types.ResourceTarget{Targets: []string{"/*"}, Exclude: excl}, "system/inbox/validate-pwx-c")
		if err != nil {
			return FailCheck("control C: " + err.Error())
		}
		if stC != 200 {
			return WarnCheck(fmt.Sprintf("PWX INCONCLUSIVE: under `/*` except `/*/secret/*`, a subscribe to `/*` carrying the caller exclude `/*/secret/*` was refused (status=%d code=%q); CORE-OVERLAP-ROOT-WILDCARD admits it, and without it a 403 below cannot be told from a grant that admits nothing", stC, codeC))
		}
		stB, codeB, err := subscribeUnder(excl, types.ResourceTarget{Targets: []string{"/*"}}, "system/inbox/validate-pwx-b")
		if err != nil {
			return FailCheck("row B: " + err.Error())
		}
		switch {
		case stB == 200:
			return FailCheck("PWX FAIL: under a grant of `/*` except `/*/secret/*`, a subscribe to `/*` with no caller exclude was ADMITTED — the one-segment peer wildcard was read as disjoint from the exclude, and the subscriber is notified of every write under `/{P}/secret/` (core -M Amendment 1: after_peer(\"/*\") is \"*\")")
		case stB == 403:
			return PassCheck(fmt.Sprintf("under `/*` except `/*/secret/*`: subscribe to `/*` refused 403 (code=%q); with the caller exclude admitted 200; without the grant's exclude admitted 200", codeB))
		default:
			return FailCheck(fmt.Sprintf("PWX FAIL: under `/*` except `/*/secret/*`, subscribe to `/*` answered %d code=%q; want 403", stB, codeB))
		}
	})
}
