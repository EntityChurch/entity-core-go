package validate

import (
	"context"
	"fmt"
	"math/rand"
	"strings"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// The arrival rows drive deliver-token DRAFT 2 Amendment 1 on one peer: the
// validator subscribes on the target with deliver_to naming an inbox on the
// target itself, so the target is both publisher and the inbox's peer. Under
// DRAFT 2 §2.4 a same-peer delivery presents the deliver token through the
// target's own dispatch chain, which canonicalizes every link in its
// granter's frame (core §5.5a). Before DRAFT 2 the same-peer branch delivered
// under the subscription handler's own grant, and none of this was checked.
//
// The control (rowDT2TargetFrame) is the token that ought to deliver. The two
// refusal rows are judged against it: a row that sees no notification while
// the control delivers nothing either shows nothing. A refused arrival is a
// delivery that did not happen, and the publisher binds a §4.7 lost marker
// naming the subscription; both refusal rows require it.

const (
	rowDT2TargetFrame   = "dt2_a_token_rooted_at_the_inbox_peer_in_its_frame_delivers"
	rowDT2SubscriberOwn = "dt2_a_subscribers_own_bare_resource_does_not_reach_the_publishers_inbox"
	rowDT2LeafFrame     = "dt2_a_leaf_in_its_granters_frame_does_not_carry_the_root_elsewhere"
	rowDT2SB1Reached    = "dt2_sb1_a_token_minted_for_another_subscriber_is_refused_past_provenance"
)

// dt2Outcome is what one arrival run observed.
type dt2Outcome struct {
	refused   *subscribeRefused // the subscribe itself was refused
	delivered bool              // a notification reached the inbox
	lost      bool              // a lost marker names the subscription
}

// dt2Run subscribes on client with deliver_to at inbox (a bare path, so the
// target's own), presenting token with included, writes once under the
// subscribed prefix, and reports what reached the inbox and the lost sink.
func dt2Run(ctx context.Context, client *PeerClient, tag, inbox string, token entity.Entity, included map[hash.Hash]entity.Entity) (dt2Outcome, error) {
	defer cleanupPath(inbox, ctx, client)
	prefix := fmt.Sprintf("system/validate/dt2-%s-%d/", tag, rand.Intn(1_000_000))
	subID, env, _, err := client.subscribe(ctx, prefix+"*", inbox, "receive", token.ContentHash, included, []string{"created"}, nil, false)
	if err != nil {
		if rd, derr := types.ExecuteResponseDataFromEntity(env.Root); derr == nil && rd.Status >= 400 {
			code, _ := decodeResultErrorCode(rd)
			return dt2Outcome{refused: &subscribeRefused{status: rd.Status, code: code}}, nil
		}
		return dt2Outcome{}, fmt.Errorf("subscribe: %w", err)
	}
	defer func() { _, _, _ = client.Unsubscribe(ctx, subID) }()
	if _, err := client.TreePut(ctx, prefix+"item", mustCreateEntity("test/dt2", map[string]string{"tag": tag})); err != nil {
		return dt2Outcome{}, fmt.Errorf("trigger write: %w", err)
	}
	var out dt2Outcome
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		time.Sleep(200 * time.Millisecond)
		if es, _, err := client.TreeListing(ctx, inbox+"/"); err == nil && len(es) > 0 {
			out.delivered = true
		}
		if !out.lost {
			out.lost = dt2LostFor(ctx, client, subID)
		}
		if out.delivered || out.lost {
			break
		}
	}
	return out, nil
}

// dt2LostFor reports whether a chain-error-lost marker under
// system/runtime/chain-errors/lost/{chain_id}/{step}/{reason}/{hash} names
// subID as its step (SUBSCRIPTION §4.7 fills step with the subscription id).
// The chain id and reason segments vary by kernel, so it walks the subtree.
func dt2LostFor(ctx context.Context, client *PeerClient, subID string) bool {
	_, ok := dt2LostMarker(ctx, client, subID)
	return ok
}

// dt2LostMarker is dt2LostFor's marker, when one names subID.
func dt2LostMarker(ctx context.Context, client *PeerClient, subID string) (types.ChainErrorLostData, bool) {
	const sink = "system/runtime/chain-errors/lost/"
	var found types.ChainErrorLostData
	var walk func(prefix string, depth int) bool
	walk = func(prefix string, depth int) bool {
		if depth == 0 {
			ent, _, err := client.TreeGet(ctx, prefix)
			if err != nil || ent.Type != types.TypeChainErrorLost {
				return false
			}
			var md types.ChainErrorLostData
			if ecf.Decode(ent.Data, &md) != nil || md.StepIndex != subID {
				return false
			}
			found = md
			return true
		}
		entries, _, err := client.TreeListing(ctx, prefix+"/")
		if err != nil {
			return false
		}
		for name := range entries {
			if walk(prefix+"/"+strings.TrimSuffix(name, "/"), depth-1) {
				return true
			}
		}
		return false
	}
	ok := walk(strings.TrimSuffix(sink, "/"), 4)
	return found, ok
}

// dt2Holder opens a second principal's own connection to the target: a fresh
// key, so its connection grant is a root the target issued to it.
func dt2Holder(ctx context.Context, client *PeerClient) (*PeerClient, error) {
	kp, err := crypto.Generate()
	if err != nil {
		return nil, err
	}
	pc, err := NewPeerClientWithKeypair(client.Addr(), kp)
	if err != nil {
		return nil, err
	}
	if err := pc.Connect(ctx); err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	for _, ch := range pc.PerformHandshake(ctx) {
		if ch.Severity == Fail {
			pc.Close()
			return nil, fmt.Errorf("handshake: %s", ch.Message)
		}
	}
	if !pc.Connected() {
		pc.Close()
		return nil, fmt.Errorf("handshake did not establish")
	}
	return pc, nil
}

func runDT2Arrival(ctx context.Context, client *PeerClient, r *CheckRunner) {
	target := string(client.RemotePeerID())
	exp := uint64(time.Now().Add(5 * time.Minute).UnixMilli())
	if parentExp, err := client.connectionCapExpiresAt(); err == nil && parentExp != nil && *parentExp < exp {
		exp = *parentExp
	}
	chainIncluded := func(tok, sig entity.Entity, more ...entity.Entity) map[hash.Hash]entity.Entity {
		out := map[hash.Hash]entity.Entity{
			tok.ContentHash:                   tok,
			sig.ContentHash:                   sig,
			client.identityEntity.ContentHash: client.identityEntity,
		}
		for _, e := range more {
			out[e.ContentHash] = e
		}
		for h, e := range client.AuthenticateIncluded() {
			out[h] = entity.Entity{Type: e.Type, Data: e.Data, ContentHash: h}
		}
		return out
	}

	r.Run(rowDT2TargetFrame, func() CheckOutcome {
		inbox := "system/inbox/validate-dt2-target-frame"
		tok, sig, err := client.CreateChainedCapGrantedTo(client.capEntity,
			deliveryGrant("/"+target+"/"+inbox, "receive"), client.RemotePeerIdentityHash(), &exp)
		if err != nil {
			return FailCheck("mint the deliver_token: " + err.Error())
		}
		out, err := dt2Run(ctx, client, "target-frame", inbox, tok, chainIncluded(tok, sig, client.capEntity))
		if err != nil {
			return FailCheck(err.Error())
		}
		if out.refused != nil {
			return FailCheck(out.refused.Error() + ": a token rooted at the target and naming the inbox in the target's frame is the one that ought to deliver (§2.1: canonicalize, do not compare as written)")
		}
		if !out.delivered {
			return FailCheck("subscribe accepted, but no notification reached the target's inbox under a token rooted at the target in its own frame")
		}
		return PassCheck("accepted and delivered: the resource /{target}/" + inbox + " names the inbox deliver_to names")
	})

	refusedOnArrival := func(out dt2Outcome, what string) CheckOutcome {
		if c, ok := r.Require(rowDT2TargetFrame); !ok {
			return c
		}
		if out.refused != nil {
			return FailCheck(out.refused.Error() + ": provenance holds (rooted at the target, granted to it), and subscribe judges no coverage (DRAFT 2 §3.1); the refusal belongs on arrival")
		}
		if out.delivered {
			return FailCheck("a notification reached the target's inbox under " + what)
		}
		if !out.lost {
			return FailCheck("not delivered under " + what + ", but no lost marker names the subscription (§4.7: a refused arrival is a delivery that did not happen)")
		}
		return PassCheck("accepted at subscribe, refused on arrival, lost marker bound: " + what)
	}

	r.Run(rowDT2SubscriberOwn, func() CheckOutcome {
		inbox := "system/inbox/validate-dt2-subscriber-own"
		tok, sig, err := client.CreateChainedCapGrantedTo(client.capEntity,
			deliveryGrant(inbox, "receive"), client.RemotePeerIdentityHash(), &exp)
		if err != nil {
			return FailCheck("mint the deliver_token: " + err.Error())
		}
		out, err := dt2Run(ctx, client, "subscriber-own", inbox, tok, chainIncluded(tok, sig, client.capEntity))
		if err != nil {
			return FailCheck(err.Error())
		}
		return refusedOnArrival(out, "the subscriber's own leaf naming bare "+inbox+" (its granter's inbox, not the target's)")
	})

	r.Run(rowDT2LeafFrame, func() CheckOutcome {
		subscriber := string(client.LocalPeerID())
		root, err := requestLeastRoot(ctx, client, []types.GrantEntry{grantOf("system/inbox", []string{"receive"}, []string{"/" + subscriber + "/system/inbox/*"}, nil)})
		if err != nil {
			return FailCheck("the target's root over /{subscriber}/system/inbox/*: " + err.Error())
		}
		inbox := "system/inbox/validate-dt2-leaf-frame"
		leafExp := exp
		if rd, derr := types.CapabilityTokenDataFromEntity(root.cap); derr == nil && rd.ExpiresAt != nil && *rd.ExpiresAt < leafExp {
			leafExp = *rd.ExpiresAt
		}
		tok, sig, err := client.CreateChainedCapGrantedTo(root.cap,
			deliveryGrant("system/inbox/*", "receive"), client.RemotePeerIdentityHash(), &leafExp)
		if err != nil {
			return FailCheck("mint the leaf: " + err.Error())
		}
		out, err := dt2Run(ctx, client, "leaf-frame", inbox, tok, chainIncluded(tok, sig, root.cap, root.sig))
		if err != nil {
			return FailCheck(err.Error())
		}
		return refusedOnArrival(out, "a leaf naming bare system/inbox/* under a root covering only /{subscriber}/system/inbox/*")
	})

	// SB1 past provenance. The token is X's: a leaf of the root the target
	// issued to X, granted to the target, naming the inbox in the target's
	// frame. It is one the inbox's peer minted for the publisher, so
	// provenance holds, and the refusal must be SB1's (§3.1 step 2a: the
	// subscriber is a granter nowhere in its chain). The control is X
	// subscribing with the same token: accepted, so the refusal of the
	// validator is attributable to SB1 and not to the token. Without this row
	// sb1_subscribe_adversary_rejected, which provenance now answers first,
	// would leave SB1 driven on the wire by nothing.
	r.Run(rowDT2SB1Reached, func() CheckOutcome {
		x, err := dt2Holder(ctx, client)
		if err != nil {
			return FailCheck("a second principal's connection to the target: " + err.Error())
		}
		defer x.Close()
		inbox := "system/inbox/validate-dt2-sb1"
		defer cleanupPath(inbox, ctx, client)
		tok, sig, err := x.CreateChainedCapGrantedTo(x.capEntity,
			deliveryGrant("/"+target+"/"+inbox, "receive"), x.RemotePeerIdentityHash(), &exp)
		if err != nil {
			return FailCheck("mint X's deliver_token: " + err.Error())
		}
		included := map[hash.Hash]entity.Entity{
			tok.ContentHash:              tok,
			sig.ContentHash:              sig,
			x.capEntity.ContentHash:      x.capEntity,
			x.identityEntity.ContentHash: x.identityEntity,
		}
		for h, e := range x.AuthenticateIncluded() {
			included[h] = entity.Entity{Type: e.Type, Data: e.Data, ContentHash: h}
		}
		prefix := fmt.Sprintf("system/validate/dt2-sb1-%d/", rand.Intn(1_000_000))
		ctlID, ctlEnv, _, err := x.subscribe(ctx, prefix+"*", inbox, "receive", tok.ContentHash, included, []string{"created"}, nil, false)
		if err != nil {
			rd, _ := types.ExecuteResponseDataFromEntity(ctlEnv.Root)
			code, _ := decodeResultErrorCode(rd)
			return SkipCheck(fmt.Sprintf("control: X's own subscribe with its own token was refused %d %q, so a refusal of the validator could not be attributed to SB1", rd.Status, code))
		}
		_, _, _ = x.Unsubscribe(ctx, ctlID)
		_, env, _, err := client.subscribe(ctx, prefix+"*", inbox, "receive", tok.ContentHash, included, []string{"created"}, nil, false)
		if err == nil {
			return FailCheck("the validator subscribed under X's deliver_token: SB1 (§3.1 step 2a) not enforced past provenance")
		}
		rd, derr := types.ExecuteResponseDataFromEntity(env.Root)
		if derr != nil {
			return FailCheck("subscribe failed without a response: " + err.Error())
		}
		return requireEmbeddedCapUnauthorized(rd, "subscribe under another principal's provenance-valid deliver_token")
	})
}
