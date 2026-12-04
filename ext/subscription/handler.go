package subscription

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// HandleSubscribe processes a subscribe operation. Called by the tree handler
// (or any handler that supports subscriptions) to create a new subscription.
func (e *Engine) HandleSubscribe(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if hctx == nil || hctx.Store == nil || hctx.LocationIndex == nil {
		return handler.NewErrorResponse(500, "internal_error", "missing store or location index")
	}
	// A-67 Amendment 3 §15.6 (A-S21-1/2): a subscribe that serves no principal
	// and is not the peer's own act refuses before anything is read or
	// stored (H-13). The peer's own is the other case, below.
	if hctx.NoAuthority() {
		return handler.NewErrorResponse(403, "capability_denied",
			"subscribe: no principal, and not the peer's own act")
	}

	// Decode subscribe request params.
	var subReq types.SubscriptionRequestData
	if len(req.Params.Data) > 0 {
		if err := ecf.Decode(req.Params.Data, &subReq); err != nil {
			return handler.NewErrorResponse(400, "invalid_params", "could not decode subscribe request")
		}
	}

	// Validate delivery token exists in included.
	if subReq.DeliverToken.IsZero() {
		return handler.NewErrorResponse(400, "missing_deliver_token", "subscribe request must include deliver_token")
	}
	deliverTokenEntity, ok := hctx.Included[subReq.DeliverToken]
	if !ok {
		return handler.NewErrorResponse(400, "missing_deliver_token", "deliver_token entity not in included")
	}

	// Validate delivery token grants delivery to the delivery URI.
	capData, err := types.CapabilityTokenDataFromEntity(deliverTokenEntity)
	if err != nil {
		return handler.NewErrorResponse(400, "invalid_deliver_token", "could not decode delivery token: "+err.Error())
	}
	if !validateDeliveryTokenScope(capData, subReq.DeliverTo.URI, subReq.DeliverTo.Operation) {
		return handler.NewErrorResponse(403, "deliver_token_insufficient",
			"delivery token does not grant access to delivery URI")
	}

	// SB1: R1 chain-root check on the embedded deliver_token via the unified
	// chain walker (PROPOSAL-UNIFIED-CHAIN-WALK-PRIMITIVE §3.2). Subscriber's
	// identity MUST be in the token's authority chain — closes the spam
	// exploit where a subscriber references admin's deliver_token to force
	// notifications to admin's inbox. The wieldability check at delivery
	// time (V7 §5.2) is non-overlapping; both are necessary.
	resolver := func(h hash.Hash) (entity.Entity, bool) {
		if ent, ok := hctx.Included[h]; ok {
			return ent, true
		}
		return hctx.Store.Get(h)
	}
	found, _, chainErr := capability.CheckCreatorAuthority(deliverTokenEntity, hctx.AuthorHash, resolver, capability.IncludedSignatureResolver(hctx.Included))
	if chainErr != nil {
		if errors.Is(chainErr, ecerrors.ErrChainUnreachable) {
			return handler.NewErrorResponse(404, "chain_unreachable",
				"deliver_token authority chain not fully resolvable from envelope or store")
		}
		if errors.Is(chainErr, ecerrors.ErrChainTooDeep) {
			return handler.NewErrorResponse(400, "chain_too_deep",
				"deliver_token authority chain exceeds maximum depth")
		}
		return handler.NewErrorResponse(500, "internal_error", "chain walk: "+chainErr.Error())
	}
	if !found {
		// Per proposal §3.2: do NOT persist the chain on rejection.
		return handler.NewErrorResponse(403, "embedded_cap_unauthorized",
			"subscriber identity not in deliver_token authority chain")
	}
	// The chain is kept below, once the subscription is accepted
	// (KeepCapability).

	// Resolve events (default to all three).
	events := subReq.Events
	if len(events) == 0 {
		events = []string{"created", "updated", "deleted"}
	}

	// Resolve limits.
	limits := subReq.Limits

	// Resource target specifies what to watch. It can be:
	//   - Bare path: "data/*" → qualified as "{localPeerID}/data/*"
	//   - Full URI:  "entity://peerB/data/*" → qualified as "peerB/data/*"
	//   - Already qualified: "peerB/data/*" → used as-is
	var target string
	if hctx.Resource != nil && len(hctx.Resource.Targets) > 0 {
		target = hctx.Resource.Targets[0]
	}
	if target == "" {
		return handler.NewErrorResponse(400, "invalid_params", "resource target is required for subscribe")
	}

	pattern := qualifyPattern(target, string(hctx.LocalPeerID))

	// EXTENSION-SUBSCRIPTION v3.13/v3.14 §2.3: include_payload requires
	// read-authorization. `subscribe` is a distinct capability from `get`;
	// without this check, an include_payload subscriber could receive entity
	// content their cap does not otherwise authorize them to read. Net
	// authorization is identical to a `tree:get` pull — moved server-side.
	if subReq.IncludePayload {
		if hctx.CallerCapability.ContentHash.IsZero() {
			return handler.NewErrorResponse(403, "payload_unauthorized",
				"include_payload requires tree:get on the subscribed resource")
		}
		callerCapData, err := types.CapabilityTokenDataFromEntity(hctx.CallerCapability)
		if err != nil {
			return handler.NewErrorResponse(403, "payload_unauthorized",
				"include_payload: cannot decode caller capability: "+err.Error())
		}
		granter, err := capability.ResolveGranterPeerID(callerCapData.Granter, hctx.Store, hctx.LocalPeerID)
		if err != nil {
			return handler.NewErrorResponse(403, "payload_unauthorized",
				"include_payload: granter unresolvable: "+err.Error())
		}
		if !capability.CheckCallerPathBounded("get", target, callerCapData, hctx.ServeBound, "system/tree", hctx.LocalPeerID, granter) {
			return handler.NewErrorResponse(403, "payload_unauthorized",
				"include_payload requires tree:get on the subscribed resource: "+target)
		}
	}

	// A-67 DRAFT 3 Amendment 1 §13.1 (SUBSCRIPTION §2.3, §4.2): what each
	// notification may carry is decided here, over the pattern, as
	// include_payload's read is. include_payload passed the get check above,
	// so it is always `hashes`.
	disclosure := decideDisclosure(hctx.CallerCapability, hctx.Store, hctx.ServeBound, hctx.LocalPeerID, target)
	// The verdict is stored with the capability it was reached under (A-67
	// DRAFT 3 Amendment 1 §13.1), and a loading engine arms nothing without
	// both. A request that serves no principal reaches here only as the
	// peer's own act (NoAuthority refused above): A-67 Amendment 3 §15.6
	// arms it for the process and stores no record, because a record would
	// carry no capability to re-decide from. Its owner re-makes it at start.
	callerCap := hctx.CallerCapability
	peerOwn := hctx.PeerOwnAct()

	// Check for renewal: same subscriber + pattern + deliver_uri. A
	// subscription of the peer's own renews only as its own act, and a
	// recorded one only as a request: the two never stand in for each other.
	existingID := e.FindRenewal(hctx.AuthorHash, pattern, subReq.DeliverTo.URI)
	if existingID != "" && e.IsPeerOwn(existingID) != peerOwn {
		existingID = ""
	}
	if existingID != "" && !peerOwn {
		return e.handleRenewal(hctx, existingID, subReq, deliverTokenEntity, callerCap, events, limits, disclosure)
	}

	// Check subscriber capacity for this prefix (S2).
	maxSubs := e.MaxSubscribersPerPrefix()
	if maxSubs > 0 {
		count := e.SubscriberCountForPrefix(pattern)
		if uint64(count) >= maxSubs {
			alternatives := e.SubscriberIdentitiesForPrefix(pattern, hctx.AuthorHash, 10)
			redirectData := types.SubscriptionRedirectData{
				Reason:       "at_capacity",
				Prefix:       pattern,
				Alternatives: alternatives,
				Capacity:     &maxSubs,
			}
			redirectEntity, err := redirectData.ToEntity()
			if err != nil {
				return nil, fmt.Errorf("create redirect entity: %w", err)
			}
			return &handler.Response{Status: handler.StatusRedirect, Result: redirectEntity}, nil
		}
	}

	// Generate subscription ID (a peer-own renewal keeps its own).
	subscriptionID := fmt.Sprintf("sub-%d", time.Now().UnixNano())
	if existingID != "" {
		subscriptionID = existingID
	}

	// Create subscription entity.
	now := uint64(time.Now().UnixMilli())
	subData := types.SubscriptionData{
		SubscriptionID:       subscriptionID,
		Pattern:              pattern,
		Events:               events,
		DeliverURI:           subReq.DeliverTo.URI,
		DeliverOperation:     subReq.DeliverTo.Operation,
		SubscriberIdentity:   hctx.AuthorHash,
		DeliverToken:         deliverTokenEntity.ContentHash,
		CreatedAt:            now,
		Limits:               limits,
		IncludePayload:       subReq.IncludePayload,
		Disclosure:           disclosure,
		SubscriberCapability: callerCap.ContentHash,
	}
	if peerOwn {
		// Armed for the process only: no record, no retention under a
		// binding. Delivery presents the token from the store.
		if _, err := hctx.Store.Put(deliverTokenEntity); err != nil {
			return handler.NewErrorResponse(500, "storage_error", "store deliver_token: "+err.Error())
		}
		if existingID != "" {
			e.Remove(existingID)
		}
		e.RegisterPeerOwn(subData)
		return subscribeResult(subscriptionID, pattern, events, limits)
	}
	subEntity, err := subData.ToEntity()
	if err != nil {
		return nil, fmt.Errorf("create subscription entity: %w", err)
	}

	// Keep the delivery token with its chain before the subscription is
	// bound: delivery presents it long after this request, which carries
	// nothing then (companion DRAFT 4 item 20), and the binding is what makes
	// the subscription deliverable (companion DRAFT 9 item 6). Every link, the
	// identities they name, and each link's granter signatures, through keep,
	// under this subscription's generation; a bind that fails ends it. The
	// subscriber's capability is kept the same way (A-67 DRAFT 3 Amendment 1
	// §13.1: "whose entity subscribe stores"): delivery checks, every time,
	// that it is still live.
	subPath := "system/subscription/" + subscriptionID
	retention, err := hctx.BeginBoundRetention(subPath, handler.DeliveryAuthority(deliverTokenEntity.ContentHash, callerCap.ContentHash))
	if err != nil {
		return handler.NewErrorResponse(500, "storage_error", err.Error())
	}
	defer retention.Abandon()
	if err := hctx.KeepCapability(deliverTokenEntity, retention.Effect()); err != nil {
		return handler.NewErrorResponse(500, "storage_error", "keep deliver_token chain: "+err.Error())
	}
	if err := hctx.KeepCapability(callerCap, retention.Effect()); err != nil {
		return handler.NewErrorResponse(500, "storage_error", "keep subscriber capability chain: "+err.Error())
	}
	if err := keepChainIdentities(hctx, callerCap, retention.Effect()); err != nil {
		return handler.NewErrorResponse(500, "storage_error", "keep subscriber capability identities: "+err.Error())
	}

	// Store subscription entity in tree.
	subHash, err := hctx.Store.Put(subEntity)
	if err != nil {
		return nil, fmt.Errorf("store subscription: %w", err)
	}
	if _, err := hctx.TreeSet(subPath, subHash, "subscribe"); err != nil {
		return nil, fmt.Errorf("bind subscription %s: %w", subscriptionID, err)
	}
	if err := retention.Bound(); err != nil {
		return handler.NewErrorResponse(500, "storage_error", "release a replaced subscription's chain: "+err.Error())
	}

	// Register in engine.
	e.Register(subData)
	return subscribeResult(subscriptionID, pattern, events, limits)
}

// subscribeResult is subscribe's 200 answer.
func subscribeResult(subscriptionID, pattern string, events []string, limits *types.SubscriptionLimitsData) (*handler.Response, error) {
	resultMap := map[string]interface{}{
		"subscription_id": subscriptionID,
		"pattern":         pattern,
		"events":          events,
	}
	if limits != nil {
		limitsRaw, _ := ecf.Encode(limits)
		resultMap["limits"] = cbor.RawMessage(limitsRaw)
	}
	resultRaw, _ := ecf.Encode(resultMap)
	resultEntity, _ := entity.NewEntity("system/subscription/result", cbor.RawMessage(resultRaw))
	return &handler.Response{Status: 200, Result: resultEntity}, nil
}

// handleRenewal updates an existing subscription's callback token.
func (e *Engine) handleRenewal(hctx *handler.HandlerContext, existingID string, subReq types.SubscriptionRequestData, deliverTokenEntity, callerCap entity.Entity, events []string, limits *types.SubscriptionLimitsData, disclosure string) (*handler.Response, error) {
	// Load existing subscription.
	subPath := "system/subscription/" + existingID
	subHash, ok := hctx.LocationIndex.Get(subPath)
	if !ok {
		return handler.NewErrorResponse(404, "subscription_not_found", "subscription entity missing from tree")
	}
	subEntity, ok := hctx.Store.Get(subHash)
	if !ok {
		return handler.NewErrorResponse(404, "subscription_not_found", "subscription entity not in store")
	}
	subData, err := types.SubscriptionDataFromEntity(subEntity)
	if err != nil {
		return handler.NewErrorResponse(500, "internal_error", "could not decode existing subscription")
	}

	// Update delivery token.
	subData.DeliverToken = deliverTokenEntity.ContentHash
	if len(events) > 0 {
		subData.Events = events
	}
	if limits != nil {
		subData.Limits = limits
	}
	// EXTENSION-SUBSCRIPTION v3.14: renewal may update include_payload. The
	// caller has already passed the v3.13 read-auth check at the entry to
	// HandleSubscribe (before reaching this path), so we persist the new
	// value unconditionally.
	subData.IncludePayload = subReq.IncludePayload
	// The verdict is the renewing request's: its capability may reveal more
	// or less than the one the subscription was made under.
	subData.Disclosure = disclosure
	subData.SubscriberCapability = callerCap.ContentHash

	// Keep the new delivery token's chain before the renewal is bound, under
	// the generation that names it. Once the renewal commits, the token it
	// replaced is no longer bound and its generation ends (companion DRAFT 9
	// item 6: a renewal that replaces a token ends its retention), while a
	// link both chains hold stays held. If the renewal fails, the bound
	// subscription keeps the chain it had. The renewing request's capability
	// is kept beside it, as at subscribe.
	retention, err := hctx.BeginBoundRetention(subPath, handler.DeliveryAuthority(deliverTokenEntity.ContentHash, callerCap.ContentHash))
	if err != nil {
		return handler.NewErrorResponse(500, "storage_error", err.Error())
	}
	defer retention.Abandon()
	if err := hctx.KeepCapability(deliverTokenEntity, retention.Effect()); err != nil {
		return handler.NewErrorResponse(500, "storage_error", "keep deliver_token chain: "+err.Error())
	}
	if err := hctx.KeepCapability(callerCap, retention.Effect()); err != nil {
		return handler.NewErrorResponse(500, "storage_error", "keep subscriber capability chain: "+err.Error())
	}
	if err := keepChainIdentities(hctx, callerCap, retention.Effect()); err != nil {
		return handler.NewErrorResponse(500, "storage_error", "keep subscriber capability identities: "+err.Error())
	}

	// Re-store updated subscription.
	newEntity, err := subData.ToEntity()
	if err != nil {
		return nil, fmt.Errorf("create updated subscription entity: %w", err)
	}
	newHash, err := hctx.Store.Put(newEntity)
	if err != nil {
		return nil, fmt.Errorf("store updated subscription: %w", err)
	}
	if _, err := hctx.TreeSet(subPath, newHash, "subscribe"); err != nil {
		return nil, fmt.Errorf("bind updated subscription %s: %w", subPath, err)
	}
	if err := retention.Bound(); err != nil {
		return handler.NewErrorResponse(500, "storage_error", "release the replaced token's chain: "+err.Error())
	}

	// Update engine's in-memory state.
	e.mu.Lock()
	if activeSub, ok := e.subscriptions[existingID]; ok {
		activeSub.data = subData
	}
	e.mu.Unlock()

	resultRaw, _ := ecf.Encode(map[string]interface{}{
		"subscription_id": existingID,
		"pattern":         subData.Pattern,
		"events":          subData.Events,
		"renewed":         true,
	})
	resultEntity, _ := entity.NewEntity("system/subscription/result", cbor.RawMessage(resultRaw))
	return &handler.Response{Status: 200, Result: resultEntity}, nil
}

// HandleUnsubscribe processes an unsubscribe operation.
func (e *Engine) HandleUnsubscribe(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if hctx == nil || hctx.Store == nil || hctx.LocationIndex == nil {
		return handler.NewErrorResponse(500, "internal_error", "missing store or location index")
	}

	// Decode cancel request params.
	var cancelReq types.SubscriptionCancelData
	if len(req.Params.Data) > 0 {
		if err := ecf.Decode(req.Params.Data, &cancelReq); err != nil {
			return handler.NewErrorResponse(400, "invalid_params", "could not decode unsubscribe request")
		}
	}
	if cancelReq.SubscriptionID == "" {
		return handler.NewErrorResponse(400, "invalid_params", "missing subscription_id")
	}

	// The peer's own subscription has no record (A-67 Amendment 3 §15.6),
	// and is ended by the peer's own act only.
	if own, ok := e.peerOwnSubscriber(cancelReq.SubscriptionID); ok {
		if !hctx.PeerOwnAct() || own != hctx.AuthorHash {
			return handler.NewErrorResponse(403, "not_subscription_owner",
				"only the original subscriber can unsubscribe")
		}
		e.Remove(cancelReq.SubscriptionID)
		resultRaw, _ := ecf.Encode(map[string]interface{}{"removed": true})
		resultEntity, _ := entity.NewEntity("system/subscription/cancel-result", cbor.RawMessage(resultRaw))
		return &handler.Response{Status: 200, Result: resultEntity}, nil
	}

	// Look up subscription.
	subPath := "system/subscription/" + cancelReq.SubscriptionID
	subHash, ok := hctx.LocationIndex.Get(subPath)
	if !ok {
		return handler.NewErrorResponse(404, "subscription_not_found", "subscription not found")
	}
	subEntity, ok := hctx.Store.Get(subHash)
	if !ok {
		return handler.NewErrorResponse(404, "subscription_not_found", "subscription entity not in store")
	}
	subData, err := types.SubscriptionDataFromEntity(subEntity)
	if err != nil {
		return handler.NewErrorResponse(500, "internal_error", "could not decode subscription")
	}

	// Verify caller is the subscriber.
	if subData.SubscriberIdentity != hctx.AuthorHash {
		return handler.NewErrorResponse(403, "not_subscription_owner",
			"only the original subscriber can unsubscribe")
	}

	// Remove from tree.
	if _, _, _, err := hctx.TreeRemove(subPath, "unsubscribe"); err != nil {
		return nil, err
	}
	// The subscription's authority ends, and its retention of the delivery
	// token's chain with it (companion DRAFT 8 item 20): every generation,
	// and the pre-generation effect a store written before DRAFT 9 holds.
	if err := hctx.ReleaseBound(subPath); err != nil {
		return handler.NewErrorResponse(500, "storage_error", "release the subscription's chain: "+err.Error())
	}
	if err := hctx.ReleaseEffect(subscriptionEffect(cancelReq.SubscriptionID)); err != nil {
		return handler.NewErrorResponse(500, "storage_error", "release the subscription's chain: "+err.Error())
	}

	// Remove from engine index.
	e.Remove(cancelReq.SubscriptionID)

	resultRaw, _ := ecf.Encode(map[string]interface{}{"removed": true})
	resultEntity, _ := entity.NewEntity("system/subscription/cancel-result", cbor.RawMessage(resultRaw))
	return &handler.Response{Status: 200, Result: resultEntity}, nil
}

// keepChainIdentities keeps, under effect, the system/peer of every granter
// and grantee capEnt's chain names. A loading engine re-verifies the stored
// capability (A-67 DRAFT 3 Amendment 2 §14.1), and verification resolves each
// link's grantee as well as its granter; KeepChain keeps a granter's identity
// with its signature, and nothing else keeps the leaf grantee's — the
// subscriber's, which this request carried. One that does not resolve here
// is skipped, not refused: dispatch, not this keep, decides whether the
// request is authorized, and a subscription kept without it fails closed at
// load (it does not re-arm).
func keepChainIdentities(hctx *handler.HandlerContext, capEnt entity.Entity, effect string) error {
	resolve := func(h hash.Hash) (entity.Entity, bool) {
		if e, ok := hctx.Included[h]; ok && e.ContentHash == h {
			return e, true
		}
		return hctx.Store.Get(h)
	}
	chain, err := capability.CollectAuthorityChain(capEnt, resolve)
	if err != nil {
		return err
	}
	durable := store.DurableContent(hctx.Store)
	for _, link := range chain {
		data, err := types.CapabilityTokenDataFromEntity(link)
		if err != nil {
			return fmt.Errorf("link %s: %w", link.ContentHash, err)
		}
		ids := []hash.Hash{data.Grantee}
		if g, single := data.Granter.SingleHash(); single {
			ids = append(ids, g)
		} else if mg, ok := data.Granter.Multi(); ok {
			ids = append(ids, mg.Signers...)
		}
		for _, id := range ids {
			if !durable.Has(id) {
				ent, ok := resolve(id)
				if !ok || ent.Type != types.TypePeer {
					continue
				}
				if _, err := durable.Put(ent); err != nil {
					return err
				}
			}
			if err := store.Retain(durable, id, effect); err != nil {
				return err
			}
		}
	}
	return nil
}

// decideDisclosure is the subscribe-time verdict on what the subscription's
// notifications may carry (A-67 DRAFT 3 Amendment 1 §13.1, two levels since
// Amendment 2 §14.1 G-20d-3): `hashes` when the caller's capability covers
// tree:get over the pattern, and `event` otherwise. There is no tree:list to
// ask about, and a listing is a get. Each read is checked as
// include_payload's is (§2.3: check_caller_path with the serve bound as the
// ceiling, over the pattern as a subject, core §6.3), so a capability that
// covers only part of the pattern takes the narrower answer. A capability that
// cannot be read, or a granter that does not resolve, is `event`: the verdict
// fails closed.
//
// It has two call sites, and they must stay one function: subscribe, over the
// live caller's capability, the request's store and the executing handler's
// serve bound; and Engine.Load, which re-decides it from the stored capability
// so a stored verdict is never authority on its own (Load's comment, SA-PY-136).
func decideDisclosure(callerCap entity.Entity, cs store.ContentStore, serveBound []types.GrantEntry, localPeerID crypto.PeerID, target string) string {
	if callerCap.ContentHash.IsZero() {
		return types.SubscriptionDisclosureEvent
	}
	capData, err := types.CapabilityTokenDataFromEntity(callerCap)
	if err != nil {
		return types.SubscriptionDisclosureEvent
	}
	granter, err := capability.ResolveGranterPeerID(capData.Granter, cs, localPeerID)
	if err != nil {
		return types.SubscriptionDisclosureEvent
	}
	if capability.CheckCallerPathBounded("get", target, capData, serveBound, "system/tree", localPeerID, granter) {
		return types.SubscriptionDisclosureHashes
	}
	return types.SubscriptionDisclosureEvent
}

// validateDeliveryTokenScope checks whether the capability token grants access
// to the specified delivery URI and operation.
func validateDeliveryTokenScope(capData types.CapabilityTokenData, deliverURI, deliverOp string) bool {
	// Normalize URI to bare path for scope comparison.
	// "entity://peerA/system/inbox/test" → "system/inbox/test"
	deliverPath := entity.ExtractHandlerPath(deliverURI)
	// Core §5.4's canonicalize reads entity://{p}/x as /{p}/x (0.8.3.30), so
	// a token naming the inbox by its absolute path names the same inbox as
	// one naming its URI. Until 2026-11-16 this compared strings and refused
	// the absolute form.
	deliverAbs := entity.NormalizePath(deliverURI)

	for _, grant := range capData.Grants {
		// §5.2 grant_readable (0.8.3.24): an unreadable grant satisfies nothing.
		if !capability.GrantReadable(grant) {
			continue
		}
		// Check handler scope includes system/inbox/*.
		if !scopeIncludes(grant.Handlers, "system/inbox") {
			continue
		}
		// Check resource scope includes the delivery path.
		if !scopeIncludes(grant.Resources, deliverPath) && !scopeIncludes(grant.Resources, deliverURI) && !scopeIncludes(grant.Resources, deliverAbs) {
			continue
		}
		// Check operation scope includes the delivery operation.
		if !scopeIncludes(grant.Operations, deliverOp) {
			continue
		}
		return true
	}
	return false
}

// qualifyPattern turns a resource target into an absolute path pattern.
// Full entity URI → "/peerID/path". Already absolute → as-is. Bare path →
// "/{localPeerID}/path".
func qualifyPattern(target, localPeerID string) string {
	if strings.HasPrefix(target, entity.Scheme) {
		uri, err := entity.ParseURI(target)
		if err == nil && uri.PeerID != "" {
			return "/" + uri.PeerID + "/" + uri.Path
		}
	}
	if strings.HasPrefix(target, "/") {
		return target // already absolute
	}
	return "/" + localPeerID + "/" + target
}

// scopeIncludes checks if a scope covers the given value.
func scopeIncludes(scope types.CapabilityScope, value string) bool {
	for _, inc := range scope.Include {
		if inc == "*" || inc == value {
			return true
		}
		// The peer wildcard (§5.4): "/*/system/inbox/*" covers every peer's
		// inbox. Compared as characters it covered none, and a legitimate
		// subscription was refused (-M, fail-closed side).
		if strings.HasPrefix(inc, "/*/") && capability.MatchesPattern(value, inc) {
			return true
		}
		// Subtree wildcard: "system/inbox/*" matches "system/inbox" and
		// "system/inbox/anything".
		if len(inc) > 1 && inc[len(inc)-1] == '*' {
			prefix := inc[:len(inc)-1] // e.g. "system/inbox/"
			base := strings.TrimSuffix(prefix, "/")
			if value == base {
				return true
			}
			if strings.HasPrefix(value, prefix) {
				return true
			}
		}
	}
	return false
}
