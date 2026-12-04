package subscription

import (
	"context"
	"fmt"
	"sync"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// MakeDeliveryFunc creates a DeliverFunc that dispatches notification
// deliveries through the given dispatcher using the peer's handler grants.
//
// Every delivery, local or remote, is authorized by the subscription's
// deliver_token, which the inbox's peer checks on arrival (deliver-token
// proposal DRAFT 2 §2.4). For a local inbox that peer is this one, through
// its own dispatch chain; the SUBSCRIPTION handler's own grant confines what
// the engine may send (§6.8) and never authorizes the arrival. Until DRAFT 2
// a local delivery was authorized by that grant, and the deliver token was
// never presented.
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

		// The EXECUTE is authored under the deliver token: a local delivery
		// presents it to this peer's own dispatch chain, which checks it as
		// it checks any arrival (deliver-token DRAFT 2 §2.4), and a remote
		// one is sent under it (below). The handler grant is the ceiling on
		// what may be sent, never the authority an arrival is judged by.
		authority := capEntity
		if req.DeliverToken.Type != "" {
			authority = req.DeliverToken
		}
		resource := req.Resource
		env, err := protocol.CreateAuthenticatedExecute(
			kp,
			identity,
			authority,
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

		// The handler grant and its signature ride along only for an envelope
		// authored under it, which DispatchLocalEnvelopePresenting refuses;
		// a deliver token's chain is bundled by the dispatcher.
		if authority.ContentHash == capEntity.ContentHash {
			env.Include(capSigEntity)
		}

		// EXTENSION-SUBSCRIPTION v3.14 §4.2: when the subscription opted into
		// include_payload, the engine attached the changed entity in req.Included.
		// Ride it through to the receiver via the envelope's `included` map so
		// the continuation chain can extract it locally without a cross-peer GET.
		for _, ent := range req.Included {
			env.Include(ent)
		}

		// EXTENSION-SUBSCRIPTION §1.2 (A-16a-4 phase 2): a cross-peer
		// notification is sent under the subscription's deliver_token, which
		// the inbox's owner rooted, through the §6.8 / §5.2 outbound gate with
		// this handler's own grant as the ceiling. Until 2026-11-16 it went
		// out on DispatchLocalEnvelope's remote branch, which bypassed the
		// gate and rode the connection's capability: the token was loaded and
		// dropped, and a token rooted anywhere was "honoured" because nothing
		// presented it. A token that is not rooted at the target, or does not
		// name this peer, now delivers nothing. A local deliver_to dispatches
		// as before.
		resp, err := dispatcher.DispatchLocalEnvelopePresenting(ctx, env, req.DeliverToken, capEntity)
		if err != nil {
			return err
		}
		// A local arrival this peer's dispatch chain refused is a delivery
		// that did not happen, and the engine binds its §4.7 lost marker
		// only on an error (deliver-token DRAFT 2 §4: refused on local
		// arrival, and a lost marker). A remote inbox's refusal is that
		// peer's to report (§2.3), as before.
		if capability.ExtractPeer(req.DeliverURI, kp.PeerID()) != kp.PeerID() {
			return nil
		}
		if rd, derr := types.ExecuteResponseDataFromEntity(resp.Root); derr == nil && rd.Status >= 300 {
			code := ""
			var re entity.Entity
			if ecf.Decode(rd.Result, &re) == nil {
				if ed, eerr := types.ErrorDataFromEntity(re); eerr == nil {
					code = ed.Code
				}
			}
			return fmt.Errorf("local delivery to %s refused on arrival: %d %s", req.DeliverURI, rd.Status, code)
		}
		return nil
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
