package validate

import (
	"context"
	"fmt"
	"math/rand"
	"strings"
	"time"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// rowSubDeliveryLiveness drives the delivery-liveness rule of
// PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ
// (DRAFT 3 Amendment 1 §13.1, Amendment 2 §14.1; arch A-28i-2): the stored
// subscriber capability is checked live at each delivery, and when it is not,
// nothing more is delivered, the subscription ends, and §4.7's lost marker
// carries the failed check's code. No row drove it across peers, which is
// why an application found a peer delivering to a revoked reader.
//
// The validator subscribes under C1, a capability it delegates to itself
// from its connection grant, and presents a deliver token minted from that
// grant, a sibling of C1. So revoking C1 revokes the subscriber's authority
// and leaves the deliver token live: a peer that judges only the deliver
// token at delivery still delivers, and the row tells the two apart.
//
// The control is one edit delivered before the revoke. Without it a peer
// that delivers nothing passes, so a control that does not deliver FAILs the
// row as not driven.
const rowSubDeliveryLiveness = "subscription_delivery_stops_when_the_subscriber_capability_is_revoked"

func runSubDeliveryLiveness(ctx context.Context, client *PeerClient, r *CheckRunner) {
	r.Run(rowSubDeliveryLiveness, func() CheckOutcome {
		target := string(client.RemotePeerID())
		exp := uint64(time.Now().Add(5 * time.Minute).UnixMilli())
		if parentExp, err := client.connectionCapExpiresAt(); err == nil && parentExp != nil && *parentExp < exp {
			exp = *parentExp
		}
		prefix := fmt.Sprintf("system/validate/sub-liveness-%d/", rand.Intn(1_000_000))
		inbox := fmt.Sprintf("system/inbox/validate-sub-liveness-%d", rand.Intn(1_000_000))
		defer cleanupPath(inbox, ctx, client)

		// C1's granter is the validator, so its resources are read in the
		// validator's frame (core §5.5a): they name the target absolutely.
		under := "/" + target + "/" + prefix + "*"
		c1, c1Sig, err := client.CreateChainedCapGrantedTo(client.capEntity, []types.GrantEntry{
			{
				Handlers:   types.CapabilityScope{Include: []string{"system/subscription"}},
				Resources:  types.CapabilityScope{Include: []string{under}},
				Operations: types.CapabilityScope{Include: []string{"subscribe", "unsubscribe"}},
			},
			{
				Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
				Resources:  types.CapabilityScope{Include: []string{under}},
				Operations: types.CapabilityScope{Include: []string{"get"}},
			},
		}, client.identityEntity.ContentHash, &exp)
		if err != nil {
			return FailCheck("mint the subscriber capability C1: " + err.Error())
		}
		tok, tokSig, err := client.CreateChainedCapGrantedTo(client.capEntity,
			deliveryGrant("/"+target+"/"+inbox, "receive"), client.RemotePeerIdentityHash(), &exp)
		if err != nil {
			return FailCheck("mint the deliver_token: " + err.Error())
		}
		params, err := types.SubscriptionRequestData{
			Events:       []string{"created"},
			DeliverTo:    types.DeliverySpec{URI: inbox, Operation: "receive"},
			DeliverToken: tok.ContentHash,
		}.ToEntity()
		if err != nil {
			return FailCheck("build subscribe request: " + err.Error())
		}
		extras := map[hash.Hash]entity.Entity{
			tok.ContentHash:                   tok,
			tokSig.ContentHash:                tokSig,
			client.capEntity.ContentHash:      client.capEntity,
			client.identityEntity.ContentHash: client.identityEntity,
		}
		uri := fmt.Sprintf("entity://%s/system/subscription", target)
		env, _, err := client.SendExecuteWithCap(ctx, uri, "subscribe", params,
			&types.ResourceTarget{Targets: []string{prefix + "*"}}, c1, c1Sig, extras)
		if err != nil {
			return FailCheck("subscribe under C1: " + err.Error())
		}
		subID, err := subscriptionIDOf(env)
		if err != nil {
			return FailCheck("subscribe under C1, not driven: " + err.Error())
		}
		defer func() { _, _, _ = client.Unsubscribe(ctx, subID) }()

		// The control: an edit before the revoke is delivered.
		if _, err := client.TreePut(ctx, prefix+"before", mustCreateEntity("test/sub-liveness", map[string]string{"edit": "before"})); err != nil {
			return FailCheck("control write: " + err.Error())
		}
		delivered := 0
		for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline) && delivered == 0; {
			time.Sleep(200 * time.Millisecond)
			delivered = inboxCount(ctx, client, inbox)
		}
		if delivered == 0 {
			return FailCheck("not driven: the control edit, before any revoke, was not delivered under C1 and its sibling deliver token")
		}

		if ok, why := revokeAtPeer(client, c1.ContentHash, map[hash.Hash]entity.Entity{
			c1.ContentHash: c1, c1Sig.ContentHash: c1Sig,
		}); !ok {
			return FailCheck("not driven: revoking C1 was refused: " + why)
		}
		if _, err := client.TreePut(ctx, prefix+"after", mustCreateEntity("test/sub-liveness", map[string]string{"edit": "after"})); err != nil {
			return FailCheck("write after the revoke: " + err.Error())
		}
		var marker types.ChainErrorLostData
		var lost bool
		after := delivered
		for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
			time.Sleep(200 * time.Millisecond)
			after = inboxCount(ctx, client, inbox)
			if !lost {
				marker, lost = dt2LostMarker(ctx, client, subID)
			}
			if after > delivered || lost {
				break
			}
		}
		if after > delivered {
			return FailCheck(fmt.Sprintf("an edit after C1 was revoked was delivered (%d notifications, %d before the revoke): the stored subscriber capability is not judged live at delivery (§13.1)", after, delivered))
		}
		if !lost {
			return FailCheck("not delivered after the revoke, but no lost marker names the subscription (§14.1: a liveness end binds §4.7's marker)")
		}
		if marker.Code != "capability_revoked" {
			return FailCheck(fmt.Sprintf("the lost marker carries %q, want capability_revoked, the failed check's code (§14.1)", marker.Code))
		}
		return PassCheck("delivered before the revoke; after it nothing was delivered, and the lost marker carries capability_revoked")
	})
}

// subscriptionIDOf reads a subscribe response's subscription id.
func subscriptionIDOf(env entity.Envelope) (string, error) {
	rd, err := types.ExecuteResponseDataFromEntity(env.Root)
	if err != nil {
		return "", fmt.Errorf("decode response: %w", err)
	}
	if rd.Status != 200 {
		code, _ := decodeResultErrorCode(rd)
		return "", fmt.Errorf("subscribe answered %d %s", rd.Status, code)
	}
	var res entity.Entity
	if err := ecf.Decode(rd.Result, &res); err != nil {
		return "", fmt.Errorf("decode result entity: %w", err)
	}
	sd, err := types.SubscriptionDataFromEntity(res)
	if err != nil {
		return "", fmt.Errorf("decode subscription: %w", err)
	}
	return sd.SubscriptionID, nil
}

// inboxCount is how many entries the inbox holds, 0 when it cannot be read.
func inboxCount(ctx context.Context, client *PeerClient, inbox string) int {
	es, _, err := client.TreeListing(ctx, strings.TrimSuffix(inbox, "/")+"/")
	if err != nil {
		return 0
	}
	return len(es)
}
