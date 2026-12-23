package protocol

import (
	"context"
	"errors"
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// DispatchLocalEnvelope routes a locally-originated envelope through the dispatch pipeline.
// Unlike DispatchEnvelope (for wire-received messages), this checks if the EXECUTE targets
// a remote peer and routes through RemoteExecute if so. This is the correct entry point
// for subscription delivery and any locally-originated dispatch that may target remote peers.
func (d *Dispatcher) DispatchLocalEnvelope(ctx context.Context, env entity.Envelope) (entity.Envelope, error) {
	// Check if the envelope targets a remote peer.
	if env.Root.Type == types.TypeExecute {
		execData, err := types.ExecuteDataFromEntity(env.Root)
		if err == nil && isRemoteURI(execData.URI, d.LocalPeerID) {
			if d.RemoteExecute == nil {
				return entity.Envelope{}, fmt.Errorf("remote execute not available for URI %s", execData.URI)
			}
			// Decode params entity from the EXECUTE's raw params field.
			var params entity.Entity
			if len(execData.Params) > 0 {
				var paramsEnt entity.Entity
				if err := ecf.Decode(execData.Params, &paramsEnt); err == nil {
					params = paramsEnt
				}
			}
			// Pass deliver_to if present on the EXECUTE.
			var async []*AsyncDelivery
			if execData.DeliverTo != nil && !execData.DeliverToken.IsZero() {
				if dtEnt, ok := env.FindIncluded(execData.DeliverToken); ok {
					async = append(async, &AsyncDelivery{
						DeliverTo:    execData.DeliverTo,
						DeliverToken: dtEnt,
					})
				}
			}
			// Thread the envelope's Included through to the remote
			// dispatch. This is the request-side dual of V7 v7.49 §3.3
			// (result-side equivalence): when a locally-originated envelope
			// targets a remote peer, its Included payload (e.g. the
			// EXTENSION-SUBSCRIPTION v3.14 include_payload entity bundled
			// by the subscription engine) MUST ride to the remote side so
			// the receiver's continuation chain can resolve hash refs from
			// hctx.Included (e.g. deref_included). Without this, the
			// envelope.Included on the source dispatcher is silently
			// dropped before the wire — exactly the gap flagged in
			// DOUBTS-CONVERGENT-MIRRORING-FOR-ARCH §7.
			//
			// AsyncDelivery.Extras is the existing pipe (added for
			// cross-peer subscribe's deliver_token + signature carrying);
			// reuse it. CreateAuthenticatedExecute dedupes auth-chain
			// entries on the remote side (helpers.go:134), so over-
			// inclusion is safe.
			if len(env.Included) > 0 {
				if len(async) == 0 {
					async = append(async, &AsyncDelivery{})
				}
				if async[0].Extras == nil {
					async[0].Extras = make(map[hash.Hash]entity.Entity, len(env.Included))
				}
				for h, ent := range env.Included {
					if _, present := async[0].Extras[h]; !present {
						async[0].Extras[h] = ent
					}
				}
			}
			resp, err := d.RemoteExecute(ctx, execData.URI, execData.Operation, params, execData.Resource, async...)
			if err != nil {
				return entity.Envelope{}, fmt.Errorf("remote dispatch: %w", err)
			}
			return d.makeResponse(execData.RequestID, resp)
		}
	}
	// Local dispatch — use standard path.
	return d.DispatchEnvelope(ctx, env, nil)
}

// LocalExecuteRequest carries the parameters needed to dispatch an EXECUTE
// in-process via the V7 §6.6 tree-walk pipeline. Used by SDK executors so
// that local dispatch honors the spec's "tree is source of truth" contract
// for all handler types — language-native AND entity-native — and produces
// observably identical results to over-the-wire dispatch.
//
// Envelope-level signature verification is skipped: the caller is in-process
// and supplies its own CallerCapability. The dispatcher still performs the
// RL1 capability scope check and the V7 §6.8 handler-grant validation.
type LocalExecuteRequest struct {
	URI       string
	Operation string
	Params    entity.Entity
	Resource  *types.ResourceTarget

	// CallerCapability is the cap the dispatcher checks the operation
	// against (RL1) and propagates as chain initiator. The SDK typically
	// supplies its peer-owner self-cap minted at startup.
	CallerCapability entity.Entity

	// Author identifies the request's logical author. For SDK self-dispatch
	// this is the local peer's id / identity-hash.
	Author     crypto.PeerID
	AuthorHash hash.Hash

	// Bounds optionally constrains TTL / depth for the dispatch tree.
	Bounds *types.BoundsData

	// RequestID is the dispatch-chain identifier used by continuation /
	// history. Optional; handlers tolerate empty.
	RequestID string

	// Included carries extra entities the request needs in handler scope
	// (e.g. the subscribe deliver_token). Merged into the child hctx's
	// Included map verbatim.
	Included map[hash.Hash]entity.Entity

	// PeerOwnAct marks the dispatch as the peer's own act (core -C
	// Amendment 1): started by the peer itself, not at anyone's request.
	// Only then does a zero CallerCapability pass a caller check. Unset, a
	// zero CallerCapability has no authority and every caller check refuses.
	// Set (with a zero CallerCapability), this dispatch is a peer-root
	// dispatch (§6.8 row 3, no check) and the handler it reaches runs as the
	// peer's own act; every sub-dispatch that handler makes runs under §5.2
	// state (b), its own grant or the capability it supplies (-C Am. 7 §13.1:
	// the peer's own act ends at the root).
	PeerOwnAct bool
}

// DispatchLocalExecute performs an in-process EXECUTE through the V7 §6.6
// tree-walk dispatch pipeline. This is the entry point SDK executors call
// for local URIs to ensure they reach the same dispatch machinery a wire
// EXECUTE would — entity-native handlers included.
//
// For cross-peer URIs the call routes through RemoteExecute (same branching
// as a handler-internal sub-dispatch via hctx.Execute).
//
// Returns the unwrapped *handler.Response; non-2xx responses come back as
// status fields, not Go errors, matching the hctx.Execute contract.
func (d *Dispatcher) DispatchLocalExecute(ctx context.Context, req LocalExecuteRequest) (*handler.Response, error) {
	origin := handler.OriginRequest
	if req.PeerOwnAct {
		origin = handler.OriginPeer
	}
	rootCtx := &handler.HandlerContext{
		Origin:            origin,
		Author:            req.Author,
		AuthorHash:        req.AuthorHash,
		LocalPeerID:       d.LocalPeerID,
		LocalIdentityHash: d.LocalIdentityHash,
		CallerCapability:  req.CallerCapability,
		Resource:          req.Resource,
		Store:             d.Store,
		LocationIndex:     d.LocationIndex,
		CapabilityIndex:   d.CapabilityIndex,
		RequestID:         req.RequestID,
		Bounds:            req.Bounds,
		Included:          req.Included,
	}
	// The dial-only option (go's SDK feature, arch B-505; core 0.8.4.15 -O
	// left the mode to the host) is set by an SDK caller on this ctx;
	// makeLocalExecute reads it there and marks every sub-request below.
	rootCtx.Execute = d.makeLocalExecute(ctx, rootCtx)
	rootCtx.GoAsync = d.submitAsync
	rootCtx.AdmitCarried = d.AdmitCarried
	rootCtx.DeliverTokenGrant = d.DeliverTokenGrant
	rootCtx.MintDeliverToken = d.makeDeliverTokenMint(rootCtx)
	// Entry-point dispatch (the in-process equivalent of wire EXECUTE):
	// the caller's capability is the L1 gate, mirroring execute.go:133's
	// FindMatchingGrant check at wire entry. V7 v7.49 §6.8's "gate on the
	// handler grant, never on caller cap" applies to sub-dispatch from
	// inside a handler — this is the entry, so the explicit cap option
	// supplies the authority.
	//
	// WithResource is REQUIRED here and mirrors wire entry, where handleExecute
	// seeds hctx.Resource = normalizeResourceTargets(execData.Resource) directly
	// on the handler's context (execute.go). This entry point instead re-dispatches
	// through makeLocalExecute, whose child context takes its resource from
	// execOpts.Resource (NOT callerCtx.Resource — the §5.2 sub-dispatch rule that a
	// child inherits no parent resource). So rootCtx.Resource above never reaches the
	// handler; without passing it as the opt, every in-process ENTRY dispatch that
	// names a resource dropped it to nil — the confused inverse of the §5.2 rule,
	// applied to an entry that is NOT a sub-dispatch. (Found by workbench-go with a
	// kernel-level reproducer; the gap was invisible because
	// subdispatch_resource_dimension_test.go exercises both sub-dispatch directions
	// but never enters through DispatchLocalExecute, which is how every SDK consumer
	// dispatches.)
	opts := []handler.ExecuteOption{
		handler.WithCapability(req.CallerCapability),
		handler.WithResource(req.Resource),
	}
	// A remote target reads no hctx.Included (that is the local child's), so
	// req.Included rides the EXECUTE's included instead: a subscribe's
	// deliver_token and its signature reach the peer that checks them.
	if len(req.Included) > 0 && isRemoteURI(req.URI, d.LocalPeerID) {
		chain := make([]entity.Entity, 0, len(req.Included))
		for _, e := range req.Included {
			chain = append(chain, e)
		}
		opts = append(opts, handler.WithIncludedChain(chain))
	}
	return rootCtx.Execute(ctx, req.URI, req.Operation, req.Params, opts...)
}

// makeLocalExecute returns a closure that dispatches a local Execute request
// through the handler registry, inheriting capability and bounds from the
// parent context. For remote URIs it delegates to RemoteExecute.
// Supports variadic ExecuteOption for overriding resource, capability, bounds, etc.
func (d *Dispatcher) makeLocalExecute(parentCtx context.Context, callerCtx *handler.HandlerContext) func(ctx context.Context, uri, operation string, params entity.Entity, opts ...handler.ExecuteOption) (*handler.Response, error) {
	return func(ctx context.Context, uri, operation string, params entity.Entity, opts ...handler.ExecuteOption) (*handler.Response, error) {
		execOpts := handler.ApplyOpts(opts)

		// The dial-only option (go's SDK feature, arch B-505): inherited from
		// the caller's context, or from the ctx this context was built under,
		// added by the option or by a ctx already carrying it, and never
		// removed. It rides ctx into the outbound layer (core/peer reads it
		// before beginning a session) and into the child's Handle, whatever
		// ctx the handler passed here: a handler that sub-dispatches under
		// context.Background() still passes it on.
		openOnly := callerCtx.OpenConnectionOnly() || execOpts.OpenConnectionOnly ||
			handler.OpenConnectionOnlyFrom(ctx) || handler.OpenConnectionOnlyFrom(parentCtx)
		if openOnly {
			ctx = handler.ContextOpenConnectionOnly(ctx)
		}

		// core -C Amendment 1 / H-13: a dispatch that serves no principal and is
		// not the peer's own act has no authority, so nothing it causes runs —
		// locally or outbound. An act is the peer's own only when marked so
		// (HandlerContext.Origin), never because a capability is absent. A
		// re-root at a presented capability serves that capability.
		if callerCtx.NoAuthority() && execOpts.CallerCapabilityOverride.Type == "" {
			resp, _ := handler.NewErrorResponse(403, "capability_denied",
				"no principal: a dispatch that is not the peer's own act has no authority to dispatch "+operation+" on "+uri)
			return resp, nil
		}

		// §1.4 dispatch_path, before anything else (post-0.8.3.30 D, F195): a
		// uri it refuses — `entity://X/…` with X not a peer_id among them — is
		// 400 invalid_path and nothing is dispatched, locally or outbound. The
		// same function gives extract_peer its answer, so the peers dimension
		// and this routing cannot disagree about the target.
		if _, err := capability.DispatchPath(uri, d.LocalPeerID); err != nil {
			resp, _ := handler.NewErrorResponse(400, "invalid_path", "sub-dispatch uri "+uri+" is not a valid address (§1.4 dispatch_path): "+err.Error())
			return resp, nil
		}

		handlerPath := entity.ExtractHandlerPath(uri)

		// chain_depth + bounds are resolved once, ahead of the local/remote
		// split. PROPOSAL-CONTINUATION-BOUNDS-PROPAGATION §3/§4 makes chain_depth
		// a system/bounds field that MUST ride a cross-peer EXECUTE and be
		// inherited across the boundary, exactly as cascade_depth is — the same
		// value that seeds the child context on a local dispatch. Before this,
		// the remote branch dropped bounds and the counter reset every hop, so
		// nothing globally bounded a cross-peer chain.
		//
		// §3.9 chain depth: a continuation advancement passes caller+1 (the sole
		// incrementing site is ext/continuation advanceForward); every other
		// dispatch inherits unchanged. The ceiling is enforced here in the
		// dispatch layer because §3.9 puts it there — a continuation that refills
		// ttl each hop has no other structural brake, and a handler cannot be
		// trusted to bound its own recursion. Response is 429 bounds_exceeded,
		// matching how ttl/budget exhaustion already surfaces (§3.9 groups the
		// three as one class; its distinct-reason suspension handler is a MAY Go
		// does not register). Deliberately NOT the 400 chain_depth_exceeded of
		// V7 §4.10(b): that is the capability-chain counter sharing a name.
		childDepth := callerCtx.ChainDepth
		if execOpts.ChainDepth != nil {
			childDepth = *execOpts.ChainDepth
		}
		if childDepth > d.maxChainDepth() {
			resp, _ := handler.NewErrorResponse(429, "bounds_exceeded",
				fmt.Sprintf("continuation chain depth %d exceeds maximum %d (EXTENSION-CONTINUATION §3.9)",
					childDepth, d.maxChainDepth()))
			return resp, nil
		}

		// Determine bounds: explicit override from opts, or decrement parent
		// bounds; then stamp the depth in so it is inherited across the wire (§4).
		var childBounds *types.BoundsData
		if execOpts.Bounds != nil {
			childBounds = execOpts.Bounds
		} else {
			var err error
			childBounds, err = decrementBounds(callerCtx.Bounds)
			if err != nil {
				resp, _ := handler.NewErrorResponse(429, "bounds_exceeded", err.Error())
				return resp, nil
			}
		}
		childBounds = stampChainDepth(childBounds, childDepth)

		// Determine if this is a local or remote URI.
		if isRemoteURI(uri, d.LocalPeerID) {
			if d.RemoteExecute == nil {
				return nil, fmt.Errorf("remote execute not available")
			}
			// A sub-dispatch that names no resource has none — the remote child
			// MUST NOT inherit the parent's (§5.2, 0.8.2; arch ROUTING-2026-08-18-g
			// §5). The receiving peer authorizes this EXECUTE through its own
			// dispatch_request check, so the §5.2 dimension binds there; sending an
			// inherited resource would populate the remote child's context with a
			// target the caller never named. Explicit opt only, nil otherwise.
			resource := execOpts.Resource
			// Pass deliver_to for async delivery on the remote peer, with a
			// deliver_token minted for it (EXTENSION-CONTINUATION §4.2 Step 4,
			// generate_internal_deliver_token): rooted here, granted to the
			// servicing peer, scoped to this one delivery. Carry deliver_to
			// AND, for cross-peer continuation dispatch, the scoped
			// dispatch_capability + its full authority chain (§4.2 case 3 /
			// §4.3 / §8.1). All ride the existing AsyncDelivery carrier; nil
			// when none apply (ordinary remote dispatch, unchanged).
			//
			// Core post-0.8.3.25 B C-10: a stored grant is never presented.
			// This site used to present callerCtx.HandlerGrant as the token
			// and mint only on an opt-in. That grant's grantee is this peer,
			// never the servicing peer, so no delivery could be authored
			// under it; go's servicing side fell back to its session cap
			// ("works by accident"), rust's did not. A delivery we cannot
			// authorize is refused here.
			var ad *AsyncDelivery
			if execOpts.DeliverTo != nil {
				targetURI, uerr := entity.ParseURI(uri)
				if uerr != nil {
					return handler.NewErrorResponse(400, "invalid_request", "sub-dispatch uri: "+uerr.Error())
				}
				// A token minted ahead (a resume mints before it consumes,
				// CONTINUATION §3.7 R4) is presented once checked; else minted.
				dt, refused := d.resultDeliverToken(crypto.PeerID(targetURI.PeerID), execOpts, callerCtx,
					"the result delivery (a stored grant is never presented, B C-10)")
				if refused != nil {
					return refused, nil
				}
				ad = &AsyncDelivery{DeliverTo: execOpts.DeliverTo, DeliverToken: dt.Capability}
				deliverTokenExtras(ad, dt.Capability, dt.Signature, dt.Identity)
				d.debugf("deliver_token: minted for %s scoped to %s:%s",
					targetURI.PeerID, execOpts.DeliverTo.URI, execOpts.DeliverTo.EffectiveOperation())
			}
			if execOpts.Capability.Type != "" || len(execOpts.IncludedChain) > 0 {
				if ad == nil {
					ad = &AsyncDelivery{}
				}
				if execOpts.Capability.Type != "" {
					capCopy := execOpts.Capability
					ad.CapabilityOverride = &capCopy
				}
				if len(execOpts.IncludedChain) > 0 {
					if ad.Extras == nil {
						ad.Extras = make(map[hash.Hash]entity.Entity, len(execOpts.IncludedChain))
					}
					for _, e := range execOpts.IncludedChain {
						ad.Extras[e.ContentHash] = e
					}
				}
			}
			// Rung 1 (PROPOSAL §3): bounds MUST ride the cross-peer EXECUTE —
			// chain_id / chain_depth / ttl / budget. This branch previously
			// dropped them, so the counter reset at the boundary and nothing
			// globally bounded a cross-peer chain. stampChainDepth left bounds
			// nil for a non-chain dispatch, so ordinary remote dispatch is
			// unchanged (no bounds invented).
			if childBounds != nil {
				if ad == nil {
					ad = &AsyncDelivery{}
				}
				ad.Bounds = childBounds
			}
			// PD-2 (0.8.2.17, §5.2): authorize this locally-originated
			// sub-dispatch BEFORE it leaves the peer. Gated on being inside an
			// executing handler (HandlerPattern set) — that is the
			// "sub-dispatch" the rule governs and the point where the ambient
			// authority is a handler grant. A top-level SELF origination
			// through DispatchLocalExecute (rootCtx has no HandlerPattern) is
			// the peer acting as itself and is authorized by the TARGET on
			// receipt, not pre-gated here (the §5.2 SELF authority case, whose
			// authority is the caller capability verified at the far end).
			//
			// D4 (0.8.2.18) scope note: caller-directed AND continuation
			// (advance/resume) originations reach this gate — both carry a
			// HandlerPattern (continuation runs via hctx.Execute, a
			// makeLocalExecute closure). Handler-AUTONOMOUS subscription
			// delivery does not enter this closure, and still meets this gate:
			// since 2026-11-16 a cross-peer notification goes through
			// DispatchLocalEnvelopePresenting (ext/subscription/delivery.go,
			// EXTENSION-SUBSCRIPTION §1.2), which calls authorizeOutboundSubdispatch
			// with the subscription's deliver_token as the presented credential
			// and the subscription handler's own grant as the ceiling. Only
			// DispatchLocalEnvelope's own remote branch (NETWORK's self-authored
			// envelopes, sent under a handler grant) is not pre-gated here.
			//
			// -C Am. 7 §13.1: a handler the peer started is "inside an executing
			// handler" too (HandlerPattern set), so its outbound sub-dispatch is
			// gated here like any other; only the peer-root dispatch is not.
			if refused := d.openOnlyRefusal(ctx, uri); refused != nil {
				return refused, nil
			}
			if callerCtx.HandlerPattern != "" {
				if code, msg, ok := d.authorizeOutboundSubdispatch(uri, operation, resource, execOpts.Capability, execOpts.IncludedChain, callerCtx.HandlerGrant); !ok {
					d.debugf("outbound sub-dispatch to %s refused: %s: %s", uri, code, msg)
					resp, _ := handler.NewErrorResponse(403, code, msg)
					return resp, nil
				}
			}
			var async []*AsyncDelivery
			if ad != nil {
				async = append(async, ad)
			}
			return d.RemoteExecute(ctx, uri, operation, params, resource, async...)
		}

		// Resolve handler from the tree (V7 §6.6). No handler is 404
		// handler_not_found, the wire road's answer (§3.3's 404 row, §6.2);
		// this road answered the domain-shaped 404 not_found until 2026-12-09.
		// A handler that resolves and cannot run is answered later, by
		// handlerStep, after this sub-dispatch's permission checks (§6.1).
		res, errCode, ok := d.resolveHandler(handlerPath)
		if !ok {
			return resolutionRefusal(errCode, handlerPath).response(), nil
		}
		pattern := res.pattern

		// Level 1 capability check on the child handler pattern.
		// V7 v7.49 §6.8: the dispatch decision is made on the executing
		// handler's grant, never on the propagated caller capability.
		// Order: explicit WithCapability override → parent's HandlerGrant.
		// No fallback to CallerCapability (the confused-deputy door).
		grantToCheck := execOpts.Capability
		if grantToCheck.Type == "" {
			grantToCheck = callerCtx.HandlerGrant
		}
		// -C Am. 7 §13.1 (⛔ security): the peer's own act is the dispatch the
		// peer itself makes, and no other. That is this closure on a context
		// that is no handler (no HandlerPattern: DispatchLocalExecute's root)
		// and is marked the peer's own act, presenting nothing. It is §6.8 row
		// 3, a peer-root dispatch: no check. Every dispatch a HANDLER makes —
		// a handler the peer started included — is a sub-dispatch and is
		// checked below under §5.2 state (b), whatever its parent's origin.
		peerRoot := callerCtx.HandlerPattern == "" && callerCtx.PeerOwnAct() &&
			execOpts.Capability.Type == "" && execOpts.CallerCapabilityOverride.Type == ""
		// Determine the child's resource target BEFORE the L1 check, and hand it
		// TO the check. §5.2's Dimension 3 tests `resource_target is not null` —
		// the field, not any wire-entry door — so a sub-dispatch that computes a
		// resource, propagates it as the child's authorization target (below), and
		// yet passes the check a literal that omits it has MOVED the resource past
		// its own scope check (arch ROUTING-2026-08-18-d §2, SA-PY-9). §6.2 assigns
		// `system/handler:register`'s install-path authorization to exactly this
		// check, and register always carries a resource (the pattern).
		//
		// A sub-dispatch that names NO resource has NO resource (§5.2, normative
		// 0.8.2; arch ROUTING-2026-08-18-g §5): the child MUST NOT inherit the
		// parent's resource targets — not into this check (nil → Dimension 3
		// deferred to the handler, exactly as the wire path when resource is
		// absent) and not into the child context below. go, py and rust are
		// aligned on this after go recommended against its own prior inheritance.
		// Inheritance would manufacture a target the caller never named — a
		// confused-deputy shape reached from the fix for a confused-deputy shape.
		// Normalize entity://localPeer/path → path when a resource IS named, so
		// local-dispatch callers can pass URI-form resources (e.g. continuation
		// OnError.URI), matching the wire-entry handleExecute behavior above.
		childResource := normalizeResourceTargets(execOpts.Resource, d.LocalPeerID)
		var matchingGrant types.GrantEntry
		var passingGrants []types.GrantEntry
		if !peerRoot {
			if grantToCheck.Type == "" {
				// §5.2 state (c) ABSENT: MUST deny 403, and a refusal of absent
				// authority is capability_denied (§5.2a, "Capability absent").
				// This answered the undefined code missing_handler_grant until
				// 2026-12-09 (-C Amendment 6 row 63's control).
				resp, _ := handler.NewErrorResponse(403, "capability_denied",
					"sub-dispatch refused: parent has no HandlerGrant and no explicit capability was supplied (§5.2 state (c))")
				return resp, nil
			}
			// -H H2: decodable as a capability includes its type. On this road a
			// caller capability reaches the check without verify_capability_chain
			// (an SDK entry's, a compute/apply override), so H1 does not see it.
			capData, err := capability.DecodeCapability(grantToCheck)
			if errors.Is(err, ecerrors.ErrCapabilityDenied) {
				resp, _ := handler.NewErrorResponse(403, "capability_denied", err.Error())
				return resp, nil
			}
			if err != nil {
				return nil, fmt.Errorf("decode capability: %w", err)
			}
			granterPeerID, gerr := capability.ResolveGranterPeerID(capData.Granter, d.Store, d.LocalPeerID)
			if gerr != nil {
				resp, _ := handler.NewErrorResponse(403, "capability_denied", "granter unresolvable: "+gerr.Error())
				return resp, nil
			}
			// Stored authority (a continuation's dispatch_capability) is verified
			// here as verify_request verifies a presented capability: chain, then
			// scope (CheckPermission below), then validity, then revocation — the
			// order the wire entry pins (execute.go). EXTENSION-CONTINUATION §3.6
			// step 5 and §4.2 put this verification in the dispatch layer. Before
			// G-A4 the local branch ran the scope step alone, so an unsigned or
			// installer-rooted /*/* capability reached any local handler, and a
			// revoked or ancestor-expired one kept working (go AUDIT-2026-11-06-a §2).
			var storedIncluded map[hash.Hash]entity.Entity
			if execOpts.StoredCapability {
				storedIncluded = includedByHash(execOpts.IncludedChain)
				storedIncluded[grantToCheck.ContentHash] = grantToCheck
				if err := capability.VerifyChainStructure(grantToCheck, storedIncluded, d.LocalPeerID); err != nil {
					resp, _ := handler.NewErrorResponse(403, "capability_denied", "stored capability does not verify: "+err.Error())
					return resp, nil
				}
			}
			// §5.6 / -41-C F8: a §6.8 sub-dispatch reads the grant against the
			// child handler's declared constraint keys, as wire dispatch does —
			// and against the values the handler understands (S-13 rev 6), so the
			// loop is the wire's loop and both roads match the same entry.
			//
			// -G Amendment 1 G4: the entry this check matched is the one the
			// handler applies. It rides to the child as MatchingGrant, as the wire
			// entry hands it over (execute.go). Dropping it here left query with no
			// constraints at all on this road (app/order served under a type_scope
			// of {app/user}) and compute combining every entry of the token.
			permitted := capability.CapabilityValidNow(capData) == capability.Valid
			if permitted {
				// -P DRAFT 3: every passing entry rides to the child, as on the wire.
				passingGrants = capability.ScopePassingGrantsForHandler(types.ExecuteData{Operation: operation, Resource: childResource}, capData, pattern, d.LocalPeerID, granterPeerID, d.constraintKeysOf(pattern), handler.ConstraintValueCheck(res.compiled))
				permitted = len(passingGrants) > 0
				if permitted {
					matchingGrant = passingGrants[0]
				}
			}
			if !permitted {
				resp, _ := handler.NewErrorResponse(403, "capability_denied", "insufficient capability for handler scope: "+pattern)
				return resp, nil
			}
			if execOpts.StoredCapability {
				if resp := d.storedCapabilityStanding(grantToCheck, storedIncluded); resp != nil {
					return resp, nil
				}
			}
		}

		// Resolve and validate the child handler's grant — same V7 §6.2 / §6.8
		// validation as wire-entry dispatch. A handler-internal sub-dispatch
		// cannot use a foreign grant for the child handler.
		// 0.8.3.13 / §6.8: a missing or invalid child-handler grant refuses the
		// sub-dispatch with 403 permission_denied — compiled handlers included
		// (the old "compiled child without a seeded grant — allow" fall-through
		// is gone; §6.9 seeds a grant for every handler at init). Then §6.1's
		// No runnable body, 501. handlerStep is the wire road's decision too.
		childHandlerGrant, ref := d.handlerStep(res, handlerPath)
		if ref != nil {
			return ref.response(), nil
		}

		// (childResource was resolved above, before the L1 resource-dimension
		// check, and is reused here as the child context's authorization target.)

		// -C Amendment 6 row 64 (§5.2 state (b); §6.8): every check the child
		// runs is judged under the sub-dispatch's authority — the capability the
		// check above ran against, the explicit one the dispatching handler
		// supplied or else its own grant — never the propagated caller
		// capability. So that is the child's CallerCapability, the field every
		// check reads. The initiator still propagates, unchanged, for
		// attribution only (PropagatedCallerCapability; §6.8 *Context
		// propagation*). Until 2026-12-09 the child's CallerCapability WAS the
		// propagated initiator, so a handler whose grant is narrower than its
		// caller sub-dispatched revoke/configure (and every other checked
		// operation) with its caller's authority: the confused-deputy door §6.8
		// forbids, and wire-invisible.
		childCallerCap := grantToCheck
		childPropagated := callerCtx.AttributionCapability()
		// The origin does NOT ride with it (-C Am. 7 §13.1, ⛔ security): the
		// peer's own act ends at the root. Only the handler the peer's own
		// dispatch reaches (peerRoot) runs as the peer's own act (§6.8 row 3,
		// no check). A sub-dispatch beneath it — a handler the peer started
		// (a timer, a hook, startup) dispatching onward — runs under §5.2
		// state (b) as any other does, and a grant that does not cover what it
		// touches is a finding about that grant, never a reason to propagate.
		// Until 2026-12-10 the child inherited callerCtx.Origin and a cleared
		// capability, so every check beneath a peer-root dispatch passed.
		childOrigin := handler.OriginRequest
		if peerRoot {
			childOrigin = handler.OriginPeer
			childCallerCap = entity.Entity{}
		}
		// EXTENSION-CONTINUATION §3.6b: a continuation advance is a new chain
		// root and re-roots the initiator at its own dispatch_capability.
		if execOpts.CallerCapabilityOverride.Type != "" {
			childCallerCap = execOpts.CallerCapabilityOverride
			childPropagated = execOpts.CallerCapabilityOverride
			childOrigin = handler.OriginRequest
		}

		// §6.8 row 1 ceiling for the child (ctx.serve_bound, 0.8.3.2/.3): max_scope
		// when the child handler declares it, else its own grant — resolved from the
		// same handler data (res) loaded for this sub-dispatch.
		childHGData, _ := types.CapabilityTokenDataFromEntity(childHandlerGrant)
		childServeBound := capability.ServeBound(res.handlerData.MaxScope, childHGData).Grants
		childCtx := &handler.HandlerContext{
			Origin:            childOrigin,
			Author:            callerCtx.Author,
			AuthorHash:        callerCtx.AuthorHash,
			LocalPeerID:       callerCtx.LocalPeerID,
			LocalIdentityHash: callerCtx.LocalIdentityHash,
			CallerCapability:  childCallerCap,
			// Attribution only (§6.8): nothing reads it to authorize.
			PropagatedCallerCapability: childPropagated,
			HandlerGrant:               childHandlerGrant,
			SubDispatchGrant:           grantToCheck,
			ServeBound:                 childServeBound,
			ServeBoundOf:               d.serveBoundOf,
			ConstraintKeysOf:           d.constraintKeysOf,
			MatchingGrant:              &matchingGrant,
			PassingGrants:              passingGrants,
			Resource:                   childResource,
			Store:                      callerCtx.Store,
			LocationIndex:              callerCtx.LocationIndex,
			CapabilityIndex:            callerCtx.CapabilityIndex,
			HandlerPattern:             pattern,
			RequestID:                  callerCtx.RequestID,
			Bounds:                     childBounds,
			ChainDepth:                 childDepth,
			// ReactiveTrigger is sourced per-dispatch from the option, NOT
			// inherited from callerCtx: it marks only the one advance the
			// delivery mechanism initiated (PROPOSAL-CONTINUATION-STANDING-MODEL
			// §3). Propagating it would wrongly tag the continuation's onward
			// chain dispatches as reactive too.
			ReactiveTrigger: execOpts.ReactiveTrigger,
			Included:        callerCtx.Included,
		}
		if openOnly {
			// Every sub-request below a marked one is marked.
			childCtx.MarkOpenConnectionOnly()
		}
		childCtx.Execute = d.makeLocalExecute(ctx, childCtx)
		childCtx.GoAsync = d.submitAsync
		childCtx.AdmitCarried = d.AdmitCarried
		childCtx.DeliverTokenGrant = d.DeliverTokenGrant
		childCtx.MintDeliverToken = d.makeDeliverTokenMint(childCtx)

		req := &handler.Request{
			Path:      handlerPath,
			Operation: operation,
			Params:    params,
			Context:   childCtx,
		}

		// Build the handler invocation. Entity-native and compiled handlers
		// go through the same sync and deliver_to paths from here — the
		// dispatcher honors deliver_to uniformly regardless of handler
		// shape. The only difference is which line invokes the
		// implementation.
		// (handlerStep refused an entity-native handler with no evaluator.)
		var entityNativeExprPath string
		if res.handlerData.ExpressionPath != "" {
			entityNativeExprPath = qualifyIfRelative(string(d.LocalPeerID), res.handlerData.ExpressionPath)
		}
		invoke := func(ctx context.Context) (*handler.Response, error) {
			// Dispatch hooks fire entry+exit around handler-from-handler
			// dispatches too (GUIDE-INSPECTABILITY v1.1 §2.1 #3). Same
			// fire-site contract as handleExecute.invoke.
			d.fireDispatchHooks(handler.DispatchEvent{
				Phase:      handler.DispatchEntry,
				TargetURI:  uri,
				Operation:  operation,
				ParamsHash: params.ContentHash,
				RequestID:  callerCtx.RequestID,
				Timestamp:  time.Now(),
			})
			var resp *handler.Response
			var err error
			if entityNativeExprPath != "" {
				resp, err = d.EvaluateExpression(ctx, entityNativeExprPath, req)
			} else {
				resp, err = res.compiled.Handle(ctx, req)
			}
			exit := handler.DispatchEvent{
				Phase:      handler.DispatchExit,
				TargetURI:  uri,
				Operation:  operation,
				ParamsHash: params.ContentHash,
				RequestID:  callerCtx.RequestID,
				Timestamp:  time.Now(),
			}
			if resp != nil {
				exit.ResponseStatus = resp.Status
				exit.ResponseHash = resp.Result.ContentHash
			}
			d.fireDispatchHooks(exit)
			return resp, err
		}

		// Async delivery for local dispatch: when deliver_to is set on
		// a handler-initiated local EXECUTE, run the handler in a
		// goroutine and route its response through deliverToInbox.
		// Mirrors the wire-entry async path and the cross-peer
		// local-execute path so all three dispatch entry points have
		// symmetric deliver_to semantics across compiled and entity-
		// native handlers.
		if execOpts.DeliverTo != nil {
			// Core post-0.8.3.25 B C-10: a stored grant is never presented,
			// so the token is minted for this delivery — this peer is both the
			// inbox's owner and the deliverer, so it is the grantee. It used to
			// be callerCtx.HandlerGrant.
			dt, refused := d.resultDeliverToken(d.LocalPeerID, execOpts, callerCtx, "the local delivery")
			if refused != nil {
				return refused, nil
			}
			deliverTokenEntity, dtSig, dtIdent := dt.Capability, dt.Signature, dt.Identity
			extendedIncluded := make(map[hash.Hash]entity.Entity, len(callerCtx.Included)+3)
			for h, ent := range callerCtx.Included {
				extendedIncluded[h] = ent
			}
			for _, e := range []entity.Entity{deliverTokenEntity, dtSig, dtIdent} {
				extendedIncluded[e.ContentHash] = e
			}
			synthExecData := types.ExecuteData{
				RequestID:    callerCtx.RequestID,
				URI:          handlerPath,
				Operation:    operation,
				DeliverTo:    execOpts.DeliverTo,
				DeliverToken: deliverTokenEntity.ContentHash,
			}
			// Same bounded-pool + backpressure semantics as the wire-entry
			// async path (EXTENSION-INBOX §9.1 MUST: handler-initiated
			// deliver_to sub-dispatches follow wire-entry async-spawning
			// semantics). Pool saturated → 429, not an unbounded goroutine.
			if !d.submitAsync(func() {
				resp, herr := invoke(ctx)
				if herr != nil {
					d.debugf("local async delivery: handler error: %v", herr)
					return
				}
				if resp == nil {
					return
				}
				if err := d.deliverToInbox(ctx, synthExecData, resp, deliverTokenEntity, extendedIncluded); err != nil {
					d.debugf("local async delivery: delivery failed: %v", err)
				}
			}) {
				d.debugf("local async delivery: dispatch pool saturated, returning 429")
				resp, _ := handler.NewErrorResponse(429, "rate_limited",
					"async delivery pool saturated; retry later")
				return resp, nil
			}
			// 202 Accepted — per EXTENSION-INBOX v5.6 §4.5, async
			// acknowledgements carry no result body (result: null).
			// Matches the wire-entry path's make202Response shape
			// (response.Result is CBOR null).
			return &handler.Response{Status: 202}, nil
		}

		return invoke(ctx)
	}
}

// decrementBounds creates a copy of bounds with TTL decremented by 1.
// Returns an error if TTL is already exhausted.

// dispatchWindow is the capability a dispatch runs under — the presented one
// (a continuation's dispatch_capability), else the executing handler's grant
// — whose chain bounds a deliver_token minted for it (EXTENSION-CONTINUATION
// §3.6a, §4.3).
func dispatchWindow(execOpts handler.ExecuteOpts, callerCtx *handler.HandlerContext) entity.Entity {
	if execOpts.Capability.Type != "" {
		return execOpts.Capability
	}
	return callerCtx.HandlerGrant
}

// storedCapabilityStanding is the validity and revocation half of verifying
// stored authority (ExecuteOpts.StoredCapability): S-8's predicate on every
// link, then is_revoked over every link (§5.1), with the codes the wire entry
// gives the same verdicts.
func (d *Dispatcher) storedCapabilityStanding(capEnt entity.Entity, included map[hash.Hash]entity.Entity) *handler.Response {
	if err := capability.ChainValidity(capEnt, included); err != nil {
		code := "capability_denied"
		switch {
		case errors.Is(err, ecerrors.ErrCapabilityNotYetValid):
			code = "capability_not_yet_valid"
		case errors.Is(err, ecerrors.ErrCapabilityExpired):
			code = "capability_expired"
		}
		resp, _ := handler.NewErrorResponse(403, code, err.Error())
		return resp
	}
	revoked, rerr := capability.Revocation(capEnt, capability.RevocationContext{
		ContentStore:  d.Store,
		LocationIndex: d.LocationIndex,
		Included:      included,
	})
	if rerr != nil {
		// S-2, as at the wire entry: an unreadable marker is never "not revoked".
		resp, _ := handler.NewErrorResponse(500, "storage_error", rerr.Error())
		return resp
	}
	if revoked {
		resp, _ := handler.NewErrorResponse(403, "capability_revoked", "capability revoked")
		return resp
	}
	// Root trust's record half (core -K K2), its own step after revocation
	// (-K DRAFT 3 §3.3), as at the wire entry.
	if err := capability.IssuedHere(capEnt, included, d.Store, d.LocationIndex); err != nil {
		resp, _ := handler.NewErrorResponse(403, "capability_denied", "stored capability does not verify: "+err.Error())
		return resp
	}
	return nil
}

// includedByHash keys a carried chain by content hash, the shape the chain
// resolver reads (it re-checks each key against the entity's own hash).
func includedByHash(chain []entity.Entity) map[hash.Hash]entity.Entity {
	m := make(map[hash.Hash]entity.Entity, len(chain))
	for _, e := range chain {
		m[e.ContentHash] = e
	}
	return m
}
