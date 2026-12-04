package subscription

import (
	"context"
	"fmt"
	"sync"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// MakeDeliveryFunc creates a DeliverFunc that dispatches notification
// deliveries through the given dispatcher using the peer's handler grants.
//
// For local delivery (same-peer), the server presents the SUBSCRIPTION
// handler's own grant — the handler that is delivering — not the subscriber's
// delivery token. The subscriber's delivery token authorizes cross-peer delivery
// (verified on the subscriber's side where granter == local_peer). For local
// dispatch, the server is calling its own handler and needs a capability whose
// root granter is itself. Until core post-0.8.3.25 rev 14 this presented the
// INBOX handler's grant, which only authorized the delivery because every
// built-in held the /*/* default self-grant; rev 14 deletes it, and the
// subscription handler's manifest now declares exactly this reach
// (`receive`). Still owed (above): deliver under the A-rooted deliver_token.
func MakeDeliveryFunc(
	kp crypto.Keypair,
	identity entity.Entity,
	cs store.ContentStore,
	li store.LocationIndex,
	dispatcher *protocol.Dispatcher,
) DeliverFunc {
	// Per-DeliverFunc handler-grant cache. The lookup is stable while the
	// peer's identity + handler grant for system/inbox don't rotate: the
	// grant entity is fetched by content hash, and findSignatureFor
	// reconstructs a deterministic ed25519 signature only to compute the
	// signature entity's content hash. Caching the resolved
	// (capEntity, capSigEntity) eliminates ~19.5µs/delivery of redundant
	// signing on the hot cross-peer delivery path (BUG-CLASSES H-G2 /
	// workbench-go Stage 5 F2a).
	//
	// Keyed by handler pattern (currently always "system/subscription" but kept
	// general so a future delivery path that calls a different handler
	// still benefits). Invalidated implicitly when the engine is rebuilt;
	// the underlying grant is content-addressed so rotation is observable
	// only by replacing the cap entity at the grant path, which is not
	// supported in-flight today.
	type cachedGrant struct {
		capEntity    entity.Entity
		capSigEntity entity.Entity
	}
	var grantCache sync.Map // pattern (string) -> cachedGrant

	return func(ctx context.Context, req DeliveryRequest) error {
		var capEntity, capSigEntity entity.Entity
		const handlerPattern = "system/subscription"
		if v, ok := grantCache.Load(handlerPattern); ok {
			cg := v.(cachedGrant)
			capEntity, capSigEntity = cg.capEntity, cg.capSigEntity
		} else {
			ce, se, err := lookupHandlerGrant(kp, identity, cs, li, handlerPattern)
			if err != nil {
				return fmt.Errorf("lookup subscription handler grant: %w", err)
			}
			grantCache.Store(handlerPattern, cachedGrant{capEntity: ce, capSigEntity: se})
			capEntity, capSigEntity = ce, se
		}

		// Build optional extras — bounds with cascade_depth (G-3, SUB §4.5).
		var extras *protocol.AsyncDelivery
		if req.CascadeDepth != nil || req.ChainID != "" {
			extras = &protocol.AsyncDelivery{
				Bounds: &types.BoundsData{
					CascadeDepth: req.CascadeDepth,
					ChainID:      req.ChainID,
				},
			}
		}

		resource := req.Resource
		env, err := protocol.CreateAuthenticatedExecute(
			kp,
			identity,
			capEntity,
			req.RequestID,
			req.DeliverURI,
			"receive",
			req.Params,
			resource,
			extras,
		)
		if err != nil {
			return fmt.Errorf("create notification execute: %w", err)
		}

		// Include the handler grant signature (granter = local peer, passes VerifyChain).
		env.Include(capSigEntity)

		// EXTENSION-SUBSCRIPTION v3.14 §4.2: when the subscription opted into
		// include_payload, the engine attached the changed entity in req.Included.
		// Ride it through to the receiver via the envelope's `included` map so
		// the continuation chain can extract it locally without a cross-peer GET.
		for _, ent := range req.Included {
			env.Include(ent)
		}

		// PD-2 / D4 — INTERIM (SUPERSEDED by arch's ruling, OWED fix below).
		// This path bypasses the makeLocalExecute outbound gate: cross-peer
		// subscription delivery originates here via DispatchLocalEnvelope and
		// never reaches the §5.2 check. spec-issue 2026-09-10-a (which framed
		// this as "the spec names no peers site") was DECLINED: EXTENSION-
		// SUBSCRIPTION §1.2 line 106 already mandates the deliver_token be
		// A-ROOTED (rooted at the peer that owns the target inbox), so a
		// conformant token's chain root granter == the delivery target and E1
		// (0.8.2.19) relaxes Dimension 4 for it — no new peers value. go's
		// deliver_token is instead B-ROOTED (CreateDeliveryTokenWithTTL parents
		// it on the connection grant), non-conformant against §1.2, which is why
		// the interim bypass "worked". OWED (see the handoff): (1) mint A-rooted
		// deliver_tokens; (2) route this delivery THROUGH the outbound gate, where
		// the A-rooted token authorizes it and a non-target-rooted token is
		// refused (the compose-vs-bypass discriminator). Until then the live
		// enforcement is subscribe-time in-chain CheckCreatorAuthority +
		// delivery-time expiry + the receiver's own §5.2 check on receipt.
		_, err = dispatcher.DispatchLocalEnvelope(ctx, env)
		return err
	}
}

// lookupHandlerGrant retrieves the server's self-granted capability for a handler pattern.
func lookupHandlerGrant(kp crypto.Keypair, identity entity.Entity, cs store.ContentStore, li store.LocationIndex, pattern string) (entity.Entity, entity.Entity, error) {
	grantPath := "system/capability/grants/" + pattern
	capHash, ok := li.Get(grantPath)
	if !ok {
		return entity.Entity{}, entity.Entity{}, fmt.Errorf("handler grant not found at %s", grantPath)
	}
	capEntity, ok := cs.Get(capHash)
	if !ok {
		return entity.Entity{}, entity.Entity{}, fmt.Errorf("handler grant entity not in store: %s", capHash)
	}

	// The grant's signature, bound at its invariant pointer when the peer
	// minted it (createHandlerGrants). Never re-signed here: core rev 3
	// S-11 — a key signs only as its holder's decision over an entity it
	// built, never a hash read from a tree path another writer may have
	// bound. Re-signing whatever capability sat at the grant path made this
	// a signing oracle for any party able to bind one there.
	sigEntity, ok := capability.LocalBoundSignature(cs, li, capEntity.ContentHash, identity)
	if !ok {
		return entity.Entity{}, entity.Entity{}, fmt.Errorf("no signature found for handler grant %s", capHash)
	}

	return capEntity, sigEntity, nil
}
