package validate

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"time"

	"go.entitychurch.org/entity-core-go/core/types"
)

// The presented-token rows drive EXTENSION-SUBSCRIPTION §1.2 end to end: the
// deliver_token is rooted at the peer that owns the target inbox, the
// delivering peer presents it, and the receiver authorizes the delivery by it
// (ENTITY-CORE-PROTOCOL §5.2) — not by whatever the delivering peer's
// connection carries. Peer B (go) subscribes and delivers; peer A, the target,
// receives. Until subscription phase 2 (2026-11-16) go delivered on its
// connection's capability, so a token rooted anywhere, or revoked at A,
// delivered under open access, and a correct one did not deliver where A grants
// an unknown peer only the defaults.
//
// subscription_presented_token runs in the open-access cohort (pass 7).
// subscription_default_grants needs A started without open access (pass 7b),
// and its first row fails closed when that posture is not armed.

const (
	catSubPresented     = "subscription_presented_token"
	catSubDefaultGrants = "subscription_default_grants"

	rowSubControl      = "xsubp_control_an_owner_rooted_token_delivers"
	rowSubRevoked      = "xsubp_a_token_revoked_at_the_owner_does_not_deliver"
	rowSubNotOwner     = "xsubp_a_token_not_rooted_at_the_owner_does_not_deliver"
	rowSubPosture      = "xsubd_posture_an_unknown_peer_cannot_receive_at_the_owner"
	rowSubDefaultsDone = "xsubd_an_owner_rooted_token_delivers_under_default_grants"
)

// xsubDeliver subscribes on b for a fresh prefix with deliver_to at an inbox on
// a, under the token mint returns, runs before (if any) after subscribing,
// writes once on b, and reports whether a notification reached a's inbox
// within wait.
func xsubDeliver(ctx context.Context, a, b *PeerClient, tag string, mint func(deliverURI string) (DeliveryChain, error), before func(DeliveryChain) error, wait time.Duration) (bool, error) {
	suffix := fmt.Sprintf("%s-%d", tag, rand.Intn(1_000_000))
	aHash, err := types.ComputePeerIdentityHashFromPeerID(a.RemotePeerID())
	if err != nil {
		return false, fmt.Errorf("A's identity hash: %w", err)
	}
	if _, err := b.TreePut(ctx, "system/peer/transport/"+types.PeerIdentityHashHex(aHash)+"/primary", tcpProfileEntityFor(string(a.RemotePeerID()), a.addr)); err != nil {
		return false, fmt.Errorf("publish A's transport profile on B: %w", err)
	}
	inbox := "system/inbox/validate-xsubp-" + suffix
	deliverURI := "entity://" + string(a.RemotePeerID()) + "/" + inbox
	dc, err := mint(deliverURI)
	if err != nil {
		return false, fmt.Errorf("mint the deliver_token: %w", err)
	}
	prefix := "system/validate/xsubp-" + suffix + "/"
	subID, env, _, err := b.SubscribeChained(ctx, prefix+"*", deliverURI, "receive", dc, []string{"created"}, nil)
	if err != nil {
		if rd, derr := types.ExecuteResponseDataFromEntity(env.Root); derr == nil && rd.Status >= 400 {
			code, _ := decodeResultErrorCode(rd)
			return false, subscribeRefused{status: rd.Status, code: code}
		}
		return false, fmt.Errorf("subscribe on B: %w", err)
	}
	defer func() { _, _, _ = b.Unsubscribe(ctx, subID) }()
	if before != nil {
		if err := before(dc); err != nil {
			return false, err
		}
	}
	if _, err := b.TreePut(ctx, prefix+"item", mustCreateEntity("test/xsubp", map[string]string{"tag": suffix})); err != nil {
		return false, fmt.Errorf("trigger on B: %w", err)
	}
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		time.Sleep(200 * time.Millisecond)
		if es, _, err := a.TreeListing(ctx, inbox+"/"); err == nil && len(es) > 0 {
			return true, nil
		}
	}
	return false, nil
}

// subscribeRefused is xsubDeliver's error when B refused the subscribe
// itself: no subscription, so nothing could be delivered.
type subscribeRefused struct {
	status uint
	code   string
}

func (e subscribeRefused) Error() string {
	return fmt.Sprintf("subscribe on B refused %d %q", e.status, e.code)
}

func ownerRooted(a, b *PeerClient) func(string) (DeliveryChain, error) {
	return func(uri string) (DeliveryChain, error) {
		return a.DeliveryTokenFor(b.RemotePeerIdentityHash(), uri, "receive", 5*time.Minute)
	}
}

func runSubscriptionPresented(ctx context.Context, clients []*PeerClient) []CheckResult {
	r := NewCheckRunner(catSubPresented)
	r.Declare(rowSubControl, "EXTENSION-SUBSCRIPTION §1.2 with ENTITY-CORE-PROTOCOL §5.2 — the control: a deliver_token rooted at A, the inbox owner, delegated to B, is presented by B and the notification reaches A's inbox. The rows below are judged against it")
	r.Declare(rowSubRevoked, "EXTENSION-SUBSCRIPTION §1.2 with ENTITY-CORE-PROTOCOL §5.1, §5.2 — the same token, revoked at A after the subscription: A refuses the presented token, and no notification reaches A's inbox")
	r.Declare(rowSubNotOwner, "EXTENSION-SUBSCRIPTION §1.2 with ENTITY-CORE-PROTOCOL §6.8, deliver-token DRAFT 2 §2 — a deliver_token rooted at B, the delivering peer, not at the inbox owner: B refuses it at subscribe, 403 deliver_token_insufficient, and no notification reaches A's inbox")
	if len(clients) < 2 {
		for _, n := range []string{rowSubControl, rowSubRevoked, rowSubNotOwner} {
			r.Run(n, func() CheckOutcome { return FailCheck(fmt.Sprintf("needs two peers (got %d)", len(clients))) })
		}
		return r.Results()
	}
	a, b := clients[0], clients[1]
	r.Run(rowSubControl, func() CheckOutcome {
		ok, err := xsubDeliver(ctx, a, b, "control", ownerRooted(a, b), nil, 5*time.Second)
		if err != nil {
			return FailCheck(err.Error())
		}
		if !ok {
			return FailCheck("no notification reached A's inbox under an owner-rooted token")
		}
		return PassCheck("delivered under a token rooted at A")
	})
	notDelivered := func(ok bool, err error, what string) CheckOutcome {
		if out, req := r.Require(rowSubControl); !req {
			return out
		}
		if err != nil {
			return FailCheck(err.Error())
		}
		if ok {
			return FailCheck("a notification reached A's inbox under " + what)
		}
		return PassCheck("not delivered under " + what)
	}
	r.Run(rowSubRevoked, func() CheckOutcome {
		ok, err := xsubDeliver(ctx, a, b, "revoked", ownerRooted(a, b), func(dc DeliveryChain) error {
			if done, msg := revokeAtPeer(a, dc.Token.ContentHash, dc.all()); !done {
				return fmt.Errorf("revoke at A: %s", msg)
			}
			return nil
		}, 3*time.Second)
		return notDelivered(ok, err, "a token revoked at A")
	})
	r.Run(rowSubNotOwner, func() CheckOutcome {
		ok, err := xsubDeliver(ctx, a, b, "notowner", func(uri string) (DeliveryChain, error) {
			tok, sig, err := b.CreateDeliveryToken(uri, "receive") // a child of B's own grant: rooted at B
			return DeliveryChain{Token: tok, Sig: sig}, err
		}, nil, 3*time.Second)
		// Deliver-token DRAFT 2 §2: B's provenance check refuses, at
		// subscribe, a token not rooted at the peer the delivery uri names.
		// That refusal is this row's pass; any other refusal is not.
		var refused subscribeRefused
		if errors.As(err, &refused) {
			if out, req := r.Require(rowSubControl); !req {
				return out
			}
			if refused.status == 403 && refused.code == "deliver_token_insufficient" {
				return PassCheck("refused at subscribe, 403 deliver_token_insufficient: a token rooted at B is not one A minted")
			}
			return FailCheck(refused.Error() + "; expected 403 deliver_token_insufficient (provenance)")
		}
		if out := notDelivered(ok, err, "a token rooted at B"); out.Severity() != Pass {
			return out
		}
		return FailCheck("B accepted the subscribe under a token rooted at B: nothing was delivered, but DRAFT 2 §2 refuses it at subscribe, 403 deliver_token_insufficient")
	})
	return r.Results()
}

func runSubscriptionDefaultGrants(ctx context.Context, clients []*PeerClient) []CheckResult {
	r := NewCheckRunner(catSubDefaultGrants)
	r.Declare(rowSubPosture, "ENTITY-CORE-PROTOCOL §4.4 default_connection_grants — the posture this category needs: A grants a peer it does not know no system/inbox receive. Fails when A grants open access, where the next row could not tell the two models apart")
	r.Declare(rowSubDefaultsDone, "EXTENSION-SUBSCRIPTION §1.2 with ENTITY-CORE-PROTOCOL §5.2 — under that posture B, a peer A does not know, delivers by the owner-rooted token it presents: the notification reaches A's inbox. A delivery on B's connection capability alone is refused here")
	if len(clients) < 2 {
		for _, n := range []string{rowSubPosture, rowSubDefaultsDone} {
			r.Run(n, func() CheckOutcome { return FailCheck(fmt.Sprintf("needs two peers (got %d)", len(clients))) })
		}
		return r.Results()
	}
	a, b := clients[0], clients[1]
	r.Run(rowSubPosture, func() CheckOutcome {
		stranger, err := NewPeerClient(a.addr)
		if err == nil {
			err = stranger.Connect(ctx)
		}
		if err != nil {
			return FailCheck("a fresh client could not connect to A: " + err.Error())
		}
		defer stranger.Close()
		stranger.PerformHandshake(ctx)
		if !stranger.Connected() {
			return FailCheck("a fresh client's handshake with A failed")
		}
		inbox := "system/inbox/validate-xsubd-posture"
		env, _, err := stranger.SendExecute(ctx, "entity://"+string(a.RemotePeerID())+"/"+inbox, "receive",
			mustCreateEntity("test/xsubd", map[string]string{"probe": "posture"}), &types.ResourceTarget{Targets: []string{inbox}})
		if err != nil {
			return FailCheck(err.Error())
		}
		st, code, _, err := extractStatusAndCode(env)
		if err != nil {
			return FailCheck(err.Error())
		}
		if st != 403 {
			return FailCheck(fmt.Sprintf("A answered a stranger's receive %d/%q, want 403: A grants open access, so this category is not measuring default grants", st, code))
		}
		return PassCheck(fmt.Sprintf("A refuses a stranger's receive %d/%q", st, code))
	})
	r.Run(rowSubDefaultsDone, func() CheckOutcome {
		if out, ok := r.Require(rowSubPosture); !ok {
			return out
		}
		ok, err := xsubDeliver(ctx, a, b, "defaults", ownerRooted(a, b), nil, 5*time.Second)
		if err != nil {
			return FailCheck(err.Error())
		}
		if !ok {
			return FailCheck("no notification reached A's inbox: B did not present the owner-rooted token, or A did not honour it")
		}
		return PassCheck("delivered under default grants, by the owner-rooted token B presented")
	})
	return r.Results()
}
