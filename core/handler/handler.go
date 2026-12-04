package handler

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// Handler processes requests dispatched to a registered path pattern.
type Handler interface {
	Handle(ctx context.Context, req *Request) (*Response, error)
	Name() string
}

// ConstraintDeclarer is implemented by a compiled handler that enforces grant
// `constraints` keys (core rev 4 S-13). Its keys are SEEDED into the stored
// system/handler's `constraint_keys` (§3.6) when the peer binds the handler;
// dispatch reads them from there, and an entry carrying a key the handler does
// not declare is skipped (never ignored — skipping a narrowing nobody enforces
// would widen the grant). A handler that does not implement this declares none.
type ConstraintDeclarer interface {
	ConstraintKeys() []string
}

// ConstraintValueChecker is implemented by a handler that declares a
// constraint key whose value is STRUCTURED (core rev 6 S-13: "a constraint
// value is fail-closed all the way down"). Declaring such a key declares that
// the handler understands every field of its value; ConstraintValueUnderstood
// reports whether it does for this value. A value it does not understand — an
// unknown field inside it, or a known field of the wrong shape — makes the
// grant entry unreadable for this handler, exactly as an undeclared key does.
// Only the handler knows the value's shape, so the handler applies the rule.
type ConstraintValueChecker interface {
	ConstraintValueUnderstood(key string, value cbor.RawMessage) bool
}

// ConstraintValueCheck returns h's ConstraintValueUnderstood, or nil when h
// declares no structured value.
func ConstraintValueCheck(h Handler) func(string, cbor.RawMessage) bool {
	if c, ok := h.(ConstraintValueChecker); ok && h != nil {
		return c.ConstraintValueUnderstood
	}
	return nil
}

// DeclaredConstraintKeys returns the constraint keys h declares, sorted, or
// nil when it declares none (or h is nil).
func DeclaredConstraintKeys(h Handler) []string {
	d, ok := h.(ConstraintDeclarer)
	if !ok || h == nil {
		return nil
	}
	keys := append([]string(nil), d.ConstraintKeys()...)
	sort.Strings(keys)
	return keys
}

// UndeclaredConstraintKey returns the first top-level key of a grant's raw
// `constraints` map that h does not declare, or "" when every key is
// declared. Unreadable constraints return a placeholder key (fail closed).
func UndeclaredConstraintKey(constraints cbor.RawMessage, h Handler) string {
	return capability.UndeclaredConstraintKey(constraints, DeclaredConstraintKeys(h))
}

// ManifestProvider is implemented by handlers that can describe themselves.
// The returned manifest is decomposed by the peer builder into a handler entity
// (at the pattern path) and an interface entity (at system/handler/{pattern}).
type ManifestProvider interface {
	Manifest() types.HandlerManifestData
}

// TypeProvider is implemented by handlers that introduce custom types.
// RegisterTypes is called during peer initialization to populate the type registry.
type TypeProvider interface {
	RegisterTypes(r *types.TypeRegistry)
}

// Request is the input to a handler.
type Request struct {
	Path      string
	Operation string
	Params    entity.Entity
	Context   *HandlerContext
}

// StatusMultiStatus indicates "binding landed, cascade incomplete" — the tree
// write succeeded but at least one Phase 1 emit consumer halted the cascade.
// Per PROPOSAL-CASCADE-SEMANTICS §4.3.
const StatusMultiStatus uint = 207

// StatusRedirect indicates the server understood the request but is redirecting
// the client elsewhere (e.g., subscription at capacity). Analogous to HTTP 303.
// Per PROPOSAL-SUBSCRIPTION-BOUNDED-FANOUT §S2.
const StatusRedirect uint = 303

// StatusAccepted — the request is accepted and completion is asynchronous,
// observed elsewhere. Used by EXTENSION-INBOX §7.1 (inbox-ack semantics —
// normative in V7 v7.46) and by EXTENSION-DURABILITY §5 (the "committed,
// completes asynchronously" verdict — within that extension's surface only).
const StatusAccepted uint = 202

// StatusPreconditionFailed — a required durability precondition could not
// be met; the operation was NOT performed (refused at acceptance, safe to
// retry elsewhere — no double-execution). Used by EXTENSION-DURABILITY §5 /
// §8 only — V7 v7.46 does NOT reserve 412 at the core level.
const StatusPreconditionFailed uint = 412

// StatusConflict — a durable request's (author, request_id) matches a
// previously preserved entry (duplicate). 409 is in V7 §3.3's reserved set
// (duplicate_request_id / path_exists); EXTENSION-DURABILITY §5 / §8 pins
// it as the duplicate-(author, request_id) outcome for the durability MUST.
const StatusConflict uint = 409

// Response is the output from a handler.
type Response struct {
	Status   uint
	Result   entity.Entity
	Included map[hash.Hash]entity.Entity
}

// NewResponse creates a response with the given status and result data.
func NewResponse(status uint, resultType string, resultData interface{}) (*Response, error) {
	raw, err := ecfEncode(resultData)
	if err != nil {
		return nil, err
	}
	ent, err := entity.NewEntity(resultType, cbor.RawMessage(raw))
	if err != nil {
		return nil, err
	}
	return &Response{Status: status, Result: ent}, nil
}

// NewErrorResponse creates an error response.
func NewErrorResponse(status uint, code, message string) (*Response, error) {
	return NewResponse(status, types.TypeError, types.ErrorData{
		Code:    code,
		Message: message,
	})
}

// ExecuteOption configures optional fields on a handler-initiated EXECUTE dispatch.
type ExecuteOption func(*ExecuteOpts)

// ExecuteOpts holds optional overrides for handler-initiated EXECUTE dispatch.
type ExecuteOpts struct {
	Resource   *types.ResourceTarget
	Capability entity.Entity
	DeliverTo  *types.DeliverySpec
	Bounds     *types.BoundsData
	// MintDeliverToken opts this dispatch into EXTENSION-CONTINUATION §4.2
	// Step 4's `generate_internal_deliver_token`: the dispatcher mints a
	// capability naming the SERVICING peer as grantee, so that peer can
	// author the result delivery back to us. Without it the servicing peer
	// improvises, and what it improvises differs per implementation (see
	// Dispatcher.mintDeliverToken).
	//
	// OPT-IN, and deliberately not the default for every `deliver_to`
	// dispatch. A minted token is correctly SCOPED — one handler, one path,
	// one operation — where the pre-existing fallback rides the connection's
	// broad session authority. Flows whose onward work inherits authority
	// from the delivery therefore behave differently under it, so the switch
	// belongs to the caller that knows its own authority model. §4.2 pins it
	// for continuation advance; that is where it is set.
	MintDeliverToken bool
	// CallerCapabilityOverride re-roots the propagated chain initiator for
	// this dispatch and everything below it.
	//
	// CallerCapability normally propagates unchanged — it is the chain
	// INITIATOR, and Level 2 (`CheckPathCapability`, V7 §6.3) consults it.
	// That is right for an ordinary sub-dispatch, which is work done on behalf
	// of the caller. It is wrong for a continuation advance:
	// EXTENSION-CONTINUATION §3.6b [MUST] makes the advance a NEW CHAIN ROOT
	// running under its own `dispatch_capability`, and forbids the onward
	// dispatch running under the authority of the delivery that triggered it —
	// §6.8's confused deputy, and worse, because the continuation's effective
	// authority would otherwise depend on which peer delivered the trigger and
	// how broad that peer's connection grant happened to be.
	//
	// Zero value = propagate unchanged (every other dispatch site).
	CallerCapabilityOverride entity.Entity
	// IncludedChain carries extra entities that MUST travel in a cross-peer
	// dispatched EXECUTE's `included` map beyond what the general V7
	// §3.1/§3.2 rule places (which is only the leaf cap). Used for the
	// continuation dispatch_capability's full authority chain
	// (EXTENSION-CONTINUATION §4.3 / §8.1). Nil for ordinary dispatch —
	// behavior is then unchanged.
	IncludedChain []entity.Entity
	// ChainDepth overrides the dispatched EXECUTE's §3.9 chain-depth counter.
	// Nil (the ordinary case) inherits the caller's depth unchanged; only a
	// continuation advancement sets it, to caller+1. See WithChainDepth.
	ChainDepth *uint64
	// ReactiveTrigger marks this dispatch as a reactive delivery trigger — an
	// advancement driven by a delivered event (an inbox route, a subscription
	// poke) rather than a bare administrative `advance` EXECUTE. It is the O1
	// signal for PROPOSAL-CONTINUATION-STANDING-MODEL §3: a reactive advance is
	// gated by delivery-reachability (already enforced upstream, at the receive)
	// and runs under the continuation's OWN dispatch_capability, so it MUST NOT
	// also require the trigger to hold advance-cap on the continuation path.
	// Per-dispatch and NOT inherited by sub-dispatches — it marks only the one
	// advance the delivery mechanism initiated. See WithReactiveTrigger.
	ReactiveTrigger bool
}

// ApplyOpts processes variadic ExecuteOptions into an ExecuteOpts struct.
func ApplyOpts(opts []ExecuteOption) ExecuteOpts {
	var o ExecuteOpts
	for _, fn := range opts {
		fn(&o)
	}
	return o
}

// WithResource overrides the resource target for the dispatched EXECUTE.
func WithResource(r *types.ResourceTarget) ExecuteOption {
	return func(o *ExecuteOpts) { o.Resource = r }
}

// WithCapability overrides the capability used for Level 1 check on the dispatched EXECUTE.
func WithCapability(cap entity.Entity) ExecuteOption {
	return func(o *ExecuteOpts) { o.Capability = cap }
}

// WithDeliverTo attaches a delivery spec to the dispatched EXECUTE.
func WithDeliverTo(spec *types.DeliverySpec) ExecuteOption {
	return func(o *ExecuteOpts) { o.DeliverTo = spec }
}

// WithCallerCapability re-roots the propagated chain initiator for this
// dispatch. See ExecuteOpts.CallerCapabilityOverride — set by continuation
// advance per EXTENSION-CONTINUATION §3.6b.
func WithCallerCapability(cap entity.Entity) ExecuteOption {
	return func(o *ExecuteOpts) { o.CallerCapabilityOverride = cap }
}

// WithDeliverTokenMint opts the dispatch into minting a real deliver_token for
// the servicing peer (EXTENSION-CONTINUATION §4.2 Step 4). See
// ExecuteOpts.MintDeliverToken for why this is opt-in.
func WithDeliverTokenMint() ExecuteOption {
	return func(o *ExecuteOpts) { o.MintDeliverToken = true }
}

// WithIncludedChain attaches extra entities (a capability's full authority
// chain: caps + signatures + granter identities) to a cross-peer dispatched
// EXECUTE's `included` map. Required for continuation cross-peer dispatch so
// the target peer can verify the scoped dispatch_capability's chain to a
// root it recognizes (EXTENSION-CONTINUATION §4.3 / §8.1). No effect on
// local dispatch.
func WithIncludedChain(entities []entity.Entity) ExecuteOption {
	return func(o *ExecuteOpts) { o.IncludedChain = entities }
}

// WithBounds overrides bounds on the dispatched EXECUTE instead of decrementing parent bounds.
func WithBounds(b *types.BoundsData) ExecuteOption {
	return func(o *ExecuteOpts) { o.Bounds = b }
}

// WithChainDepth sets the dispatched EXECUTE's EXTENSION-CONTINUATION §3.9
// chain-depth counter. Only a continuation advancement dispatch uses it, at
// caller+1; every other dispatch inherits the caller's depth unchanged.
//
// The counter is the structural brake on a self-referential continuation
// loop — NOT ttl. §3.9 is explicit that "continuation advancement dispatches
// with fresh TTL/budget but inherits the chain depth counter", so a chain
// that dispatches back into its own trigger refills ttl every hop and is
// bounded only by this. That is why §3.9 lands before step 6's fresh bounds
// (arch ruling 15) rather than after.
//
// Deliberately NOT a bounds field: §3.9 pins it as a per-peer execution
// context counter that is not carried in system/bounds on the wire, so
// cross-peer chains reset it at each peer boundary. Each peer bounds its own
// local execution depth; global chain length is bounded by ttl on the wire.
func WithChainDepth(d uint64) ExecuteOption {
	return func(o *ExecuteOpts) { o.ChainDepth = &d }
}

// WithReactiveTrigger marks a handler-initiated advance dispatch as a reactive
// delivery trigger (PROPOSAL-CONTINUATION-STANDING-MODEL §3). The delivery
// mechanism — the inbox route that finds a continuation at a delivered path, or
// a subscription poke — sets this so the continuation advances under its OWN
// dispatch_capability without the trigger needing advance-cap on the path. A
// bare administrative `advance` EXECUTE never sets it and stays path-cap-gated.
// In-process only; no wire field (the authority split is a local check-site
// correction).
func WithReactiveTrigger() ExecuteOption {
	return func(o *ExecuteOpts) { o.ReactiveTrigger = true }
}

// HandlerContext provides the execution environment for handlers.
type HandlerContext struct {
	// PeerRevocations is the dispatcher's S-9 cache of revocations for keys
	// this peer does not know (core rev 4); consulted with the subtree.
	PeerRevocations *capability.PeerRevocationCache
	// OnKeyRevoked, when set, is called after this context binds a key's
	// revocation, or a deny entry without `before` (core rev 4 S-9): every
	// session with that key ends.
	OnKeyRevoked func(peer hash.Hash)
	// GranterRevoke is true when this request is a §6.2 case-(b) revoke
	// (core rev 4 S-7): its `capability` is the target, and the author's
	// authority is its own grant on the target's chain. The revoke handler
	// reads it to tell a constituent's withdrawal from a whole-root revoke.
	GranterRevoke bool
	// RevokeUnresolved marks a case-(a) revoke whose target does not resolve
	// here to a chain rooted at this peer, and that this peer did not author
	// (core rev 10 S-7). The handler answers 404 target_unresolved: nothing
	// is recorded, and the revoker's remedy is to present the chain.
	RevokeUnresolved bool
	// CarriedSignatures are the verified signatures this request's
	// `included` carries, by target (core rev 9 S-10). They are request-scoped
	// — visible through the overlay — until an operation binds their target:
	// TreeSet then binds them with it.
	CarriedSignatures map[hash.Hash][]CarriedSignature
	Author            crypto.PeerID
	AuthorHash        hash.Hash
	// SessionPeerID is the authenticated session/connection peer — the
	// peer that holds the underlying connection over which this EXECUTE
	// arrived. For direct EXECUTE this equals Author (the wire-author);
	// for cross-peer dispatch (Bob's relay re-issues Alice's EXECUTE to
	// Charlie's relay) they diverge — Author stays Alice (wire signer),
	// SessionPeerID becomes Bob (the connecting peer). Used by handlers
	// whose policy is *placement-identity* rather than *authorization-
	// identity* — e.g. RELAY §3.2 `put_by == authenticated caller`
	// (cohort R6/R7 ratification: session-peer, not wire-author). Empty
	// for in-process / internal dispatches (no wire session).
	SessionPeerID crypto.PeerID
	LocalPeerID   crypto.PeerID
	// LocalIdentityHash is the content hash of this peer's own system/peer
	// entity — the `revoked_by` of a revocation the peer decides itself
	// (core rev 3 S-7), and the identity a handler acts as.
	LocalIdentityHash hash.Hash
	CallerCapability  entity.Entity
	HandlerGrant      entity.Entity
	// ServeBound is §6.8 row 1's ceiling — `ctx.serve_bound` (ENTITY-CORE-PROTOCOL
	// §6.3, 0.8.3.3): how far a caller may DIRECT this handler. It is the manifest's
	// `max_scope` grants when declared, otherwise the handler's own grant
	// (capability.ServeBound). Read by CheckPathCapability (and any row-1 caller-
	// serving access) as the second authority intersected with the caller's
	// capability. Populated by the Dispatcher beside HandlerGrant; nil in manually-
	// built test contexts, in which case CheckPathCapability enforces the caller
	// check alone (a nil ceiling is treated as "no narrower bound known here", not
	// as an all-deny — the ceiling is a narrowing, and an absent one cannot narrow).
	ServeBound    []types.GrantEntry
	MatchingGrant *types.GrantEntry // grant entry that passed CheckPermission (for constraints)
	Resource      *types.ResourceTarget
	Store         store.ContentStore
	LocationIndex store.LocationIndex
	// CapabilityIndex is the observational hash→path index for
	// system/capability/token bindings (V7 v7.62 §5.1 capability_path_for).
	// Populated automatically by TreeSet/TreeRemove for cap entities; consumed
	// by is_revoked. May be nil in manually-built test contexts — TreeSet
	// gracefully no-ops the record when so.
	CapabilityIndex capability.CapabilityIndex
	HandlerPattern  string
	RequestID       string
	Bounds          *types.BoundsData
	// ChainDepth is the EXTENSION-CONTINUATION §3.9 chain-depth counter for
	// this execution context: how many continuation advancements deep this
	// dispatch sits. Incremented only by a continuation advancement dispatch
	// (see WithChainDepth); inherited unchanged by every other sub-dispatch.
	//
	// Zero at wire entry BY DESIGN, not by omission — §3.9 pins the counter as
	// per-peer and not carried in bounds, so a cross-peer chain resets it at
	// each peer boundary. Each peer bounds its own local execution depth.
	ChainDepth uint64
	// ReactiveTrigger is true when this execution is a reactive delivery-driven
	// advancement (set via WithReactiveTrigger by the inbox/subscription
	// delivery path), false for a bare administrative `advance` EXECUTE. Read by
	// the continuation advance handler to select the authority gate per
	// PROPOSAL-CONTINUATION-STANDING-MODEL §3 (the O1 signal). Sourced per-
	// dispatch from ExecuteOpts, NOT inherited from the parent context, so it
	// marks only the advance the delivery mechanism initiated — never its
	// onward chain dispatches.
	ReactiveTrigger bool
	Included        map[hash.Hash]entity.Entity
	// Execute dispatches a local or remote EXECUTE request from within a handler.
	// Injected by the Dispatcher at dispatch time to avoid import cycles.
	// Handlers call this to invoke other handlers, governed by capabilities and bounds.
	Execute func(ctx context.Context, uri, operation string, params entity.Entity, opts ...ExecuteOption) (*Response, error)
	// GoAsync runs fn on the dispatcher's bounded async-dispatch pool for
	// fire-and-forget work that must not block the serve loop (e.g. inbox
	// receive → continuation advance). Injected by the Dispatcher. Returns
	// false WITHOUT running fn when the pool is saturated or stopped — the
	// handler must then apply backpressure (durable-mailbox fallback / 429)
	// rather than spawn an unbounded goroutine. Nil when no dispatcher wired
	// the context (manually-built test contexts): callers fall back to a
	// plain `go fn()` so behavior is preserved off the bounded path.
	GoAsync func(fn func()) bool
	// ConnectionState holds *protocol.ConnectionState for connect handlers.
	// Typed as interface{} to avoid import cycle (handler cannot import protocol).
	ConnectionState interface{}
}

// EffectiveTargets is the §5.2 effective target list for this request: the
// canonicalized resource targets minus those the CALLER excluded. It is the
// single derivation point for a handler's subject (§5.2 subject rule, 0.8.2.20)
// — the authorizer (CheckResourceScope) and every handler MUST draw their
// subject from this one function, never from hctx.Resource.Targets directly.
func (hctx *HandlerContext) EffectiveTargets() []string {
	return capability.EffectiveTargets(hctx.Resource, hctx.LocalPeerID)
}

// ExtractResourcePath returns the first EFFECTIVE resource target (§5.2), or ""
// if the effective set is empty. Callers that must distinguish absent / ambiguous
// / malformed with the §3.3 codes use ResourceSubject instead; this is for
// handlers whose empty case is a legitimate operation (e.g. tree:get listing).
func (hctx *HandlerContext) ExtractResourcePath() string {
	eff := hctx.EffectiveTargets()
	if len(eff) == 0 {
		return ""
	}
	return eff[0]
}

// ResourceSubject resolves the single subject path for a resource-requiring
// operation, applying §3.3's cardinality rule to the EFFECTIVE set (0.8.2.20):
// an empty effective list → 400 path_required (an absent resource and one whose
// only target the caller excluded are the same case), more than one → 400
// ambiguous_resource, a single pattern target → 400 malformed_resource. On
// success returns (effective[0], nil).
//
// Indexing hctx.Resource.Targets[0] here is the F68 bypass: targets:[P,Q]
// exclude:[P] with Q in-grant has effective [Q] (size one, so the cardinality
// check says proceed) while Targets[0] is P — the cardinality check is the
// ambiguity rule and carries none of the authority; the selection does. The
// subject is effective[0], never Targets[0].
func (hctx *HandlerContext) ResourceSubject(op string) (string, *Response) {
	eff := hctx.EffectiveTargets()
	if len(eff) == 0 {
		resp, err := NewErrorResponse(400, "path_required",
			op+" requires a resource target path")
		if err != nil {
			return "", &Response{Status: 400}
		}
		return "", resp
	}
	if len(eff) > 1 {
		resp, err := NewErrorResponse(400, "ambiguous_resource",
			op+" requires exactly one effective resource target")
		if err != nil {
			return "", &Response{Status: 400}
		}
		return "", resp
	}
	if capability.IsPattern(eff[0]) {
		resp, err := NewErrorResponse(400, "malformed_resource",
			op+" requires a concrete resource path, not a pattern: "+eff[0])
		if err != nil {
			return "", &Response{Status: 400}
		}
		return "", resp
	}
	return eff[0], nil
}

// CheckPathCapability performs a Level 2 capability check for the given
// operation and path against the CALLER'S capability ALONE. Returns a 403 error
// response if the caller's capability does not cover the path, or nil if the
// check passes (or no capability present).
//
// This is NOT the §6.8 row-1 serve-bound check — it carries no ceiling. Use it for
// a caller-ENTITLEMENT gate, where the "operation" names a capability permission
// the caller must hold (e.g. registry pin-bindings) rather than a path the handler
// serves on the caller's behalf. For a genuine caller-serving path access (row 1,
// where the handler's own reach must also bound the caller), use CheckCallerPath.
// The row is decided PER ACCESS at the call site, never as a blanket property of a
// helper (§6.8 discriminator, 0.8.2.21; RZ-B).
func (hctx *HandlerContext) CheckPathCapability(operation, path string) *Response {
	if !hctx.CallerCapability.ContentHash.IsZero() {
		capData, err := types.CapabilityTokenDataFromEntity(hctx.CallerCapability)
		if err == nil {
			// Cap-resource canonicalization uses the chain-root namespace which,
			// per VerifyChain Site 3, equals the local peer for any validated
			// chain (PROPOSAL §PR-8 / V7 §5.5).
			if !capability.CheckPathPermission(operation, path, capData, hctx.HandlerPattern, hctx.LocalPeerID, hctx.LocalPeerID) {
				resp, err := NewErrorResponse(403, "capability_denied",
					"insufficient capability for path: "+path)
				if err != nil {
					return &Response{Status: 403}
				}
				return resp
			}
		}
	}
	return nil
}

// CheckCallerPath performs the §6.8 row-1 Level-2 path check for a caller-SERVING
// access (check_caller_path, ENTITY-CORE-PROTOCOL §6.3, 0.8.3.1): the caller's
// capability AND the handler's serve bound (ctx.serve_bound) must BOTH cover the
// path. Returns a 403 error response if either fails, or nil on success (or when
// no caller capability is present).
//
// The serve-bound ceiling (hctx.ServeBound) denies a caller-serving reach that
// exceeds the handler's own declared reach even when the caller's capability is
// wider — a caller cannot direct the handler past its serve bound. When no serve
// bound is populated (manually-built test contexts, ServeBound == nil), the
// ceiling cannot narrow and the caller check stands alone; in production the
// Dispatcher always populates it beside HandlerGrant.
//
// Call this (not CheckPathCapability) when the access serves a live caller's
// request at a path — a path the caller named, or one derived within that request
// (a listing entry, an extract/snapshot binding, a merge expansion, a
// subscription payload). The call site decides the row, not the helper (RZ-B).
func (hctx *HandlerContext) CheckCallerPath(operation, path string) *Response {
	if hctx.CallerCapability.ContentHash.IsZero() {
		return nil
	}
	capData, err := types.CapabilityTokenDataFromEntity(hctx.CallerCapability)
	if err != nil {
		return nil
	}
	// principalGranterPeerID = localPeerID: cap-resource canonicalization uses the
	// chain-root namespace, which per VerifyChain Site 3 equals the local peer for
	// any validated chain (PROPOSAL §PR-8 / V7 §5.5).
	var ok bool
	if hctx.ServeBound == nil {
		ok = capability.CheckPathPermission(operation, path, capData, hctx.HandlerPattern, hctx.LocalPeerID, hctx.LocalPeerID)
	} else {
		ceiling := types.CapabilityTokenData{Grants: hctx.ServeBound}
		ok = capability.CheckCallerPath(operation, path, capData, ceiling, hctx.HandlerPattern, hctx.LocalPeerID, hctx.LocalPeerID)
	}
	if !ok {
		resp, nerr := NewErrorResponse(403, "capability_denied",
			"insufficient capability for path: "+path)
		if nerr != nil {
			return &Response{Status: 403}
		}
		return resp
	}
	return nil
}

// TreeSet writes a hash to the location index with execution context from this
// handler context. All handler writes to the tree MUST use this method (not
// LocationIndex.Set directly) so that execution context propagates to sync
// hooks and event consumers (history, subscriptions, etc.).
//
// The capability recorded in the mutation context is selected per-write:
// if the caller's capability covers the write path, it is used (caller-authorized);
// otherwise the handler's own grant is used (handler-authorized).
// See EXPLORATION-EXECUTION-CONTEXT-AND-GRANT-AUTHORITY §4.
//
// A non-nil error means the binding did NOT commit (storage failure: SQLITE_BUSY
// past the configured timeout, disk full, corruption, etc.). Per V7 §2688 the
// caller MUST propagate the error and abort the enclosing operation — partial
// ingestion state is forbidden.
func (hctx *HandlerContext) TreeSet(path string, h hash.Hash, operation string) (*store.CascadeResult, error) {
	if err := hctx.refuseMarkerSet(path, h, operation); err != nil {
		return nil, err
	}
	if err := hctx.refuseUnverifiedSignatureSet(path, h); err != nil {
		return nil, err
	}
	if err := hctx.refusePeerRevocationSet(path, h); err != nil {
		return nil, err
	}
	ctx := hctx.mutationContext(path, operation)
	var (
		cr  *store.CascadeResult
		err error
	)
	if cw, ok := hctx.LocationIndex.(store.ContextualWriter); ok {
		cr, err = cw.SetWithContext(path, h, ctx)
	} else {
		err = hctx.LocationIndex.Set(path, h)
	}
	// Observational cap-binding index: V7 v7.62 §5.1 capability_path_for
	// is populated by recording every successful tree-bind of a
	// system/capability/token entity. Lookup at is_revoked time then walks
	// hash → path → check binding (defense in depth) and feeds the marker
	// check at system/capability/revocations/{link_hash_hex}, for every link
	// (core rev 2 S-7).
	if err == nil {
		hctx.recordCapBinding(path, h)
		hctx.persistSignerIdentity(path, h)
		// Core rev 4 S-9: binding a key's revocation, or a deny entry without
		// `before`, ends every session with that key.
		if hctx.OnKeyRevoked != nil {
			if peer, ok := capability.KeyEndingBind(hctx.Store, path, hctx.LocalPeerID.String(), h); ok {
				hctx.OnKeyRevoked(peer)
			}
		}
		hctx.bindCachedOnAuthority(path, h)
		if err2 := hctx.bindCarriedSignatures(path, h); err2 != nil {
			return cr, err2
		}
	}
	return cr, err
}

// CarriedSignature is one verified signature an envelope's `included` carries
// (core rev 9 S-10): its invariant-pointer slot, the signature, and its
// signer's system/peer.
type CarriedSignature struct {
	Path      string
	Signature entity.Entity
	Signer    entity.Entity
}

// bindCarriedSignatures is core rev 9 S-10's "an operation that binds an
// entity also binds the verified signatures its `included` carries over that
// entity": the caller's capability for the operation authorizes both, and the
// statement goes on counting (§7.8 (a)). Carrying alone persists nothing.
// A signature slot bind is not itself an entity bind for this purpose.
func (hctx *HandlerContext) bindCarriedSignatures(path string, h hash.Hash) error {
	sigs := hctx.CarriedSignatures[h]
	if len(sigs) == 0 {
		return nil
	}
	if _, _, slot := capability.SignatureSlot(path, hctx.LocalPeerID.String()); slot {
		return nil
	}
	durable := store.DurableContent(hctx.Store)
	idx := store.DurableIndex(hctx.LocationIndex)
	for _, c := range sigs {
		if cur, ok := idx.Get(c.Path); ok && cur == c.Signature.ContentHash {
			continue // a re-carried signature already bound: unchanged
		}
		for _, e := range []entity.Entity{c.Signer, c.Signature} {
			if !durable.Has(e.ContentHash) {
				if _, err := durable.Put(e); err != nil {
					return fmt.Errorf("bind carried signature %s: %w", c.Signature.ContentHash, err)
				}
			}
		}
		if _, err := hctx.TreeSet(c.Path, c.Signature.ContentHash, "signature-bind"); err != nil &&
			!errors.Is(err, ErrSignatureSlotTaken) {
			return fmt.Errorf("bind carried signature at %s: %w", c.Path, err)
		}
	}
	return nil
}

// bindCachedOnAuthority is S-9's "bound if the key gains authority while
// cached" (core rev 5): after a bind of h at path, every key that bind gives
// authority here (a policy entry, a stored link) whose revocation the cache
// holds is bound in the grow-only subtree, and its sessions end.
func (hctx *HandlerContext) bindCachedOnAuthority(path string, h hash.Hash) {
	cache := hctx.PeerRevocations
	if cache.Len() == 0 {
		return
	}
	for _, k := range capability.KeysGainingAuthority(hctx.Store, path, hctx.LocalPeerID.String(), h) {
		rev, ok := cache.Get(k)
		if !ok {
			continue
		}
		if capability.BindPeerRevocation(hctx.Store, hctx.LocationIndex, hctx.LocalPeerID.String(), rev) {
			cache.Remove(k)
			if hctx.OnKeyRevoked != nil {
				hctx.OnKeyRevoked(k)
			}
		}
	}
}

// TreeRemove removes a path from the location index with execution context.
// All handler removals from the tree MUST use this method.
func (hctx *HandlerContext) TreeRemove(path string, operation string) (hash.Hash, bool, *store.CascadeResult) {
	if capability.IsPeerRevocationPath(path, hctx.LocalPeerID.String()) {
		// Core rev 3 S-9: peer self-revocations are kept forever.
		return hash.Hash{}, false, nil
	}
	if capability.IsRevocationMarkerPath(path, hctx.LocalPeerID.String()) {
		// Core rev 2 S-7: the revocation set is grow-only. Unbinding a marker
		// un-revokes, so no operation — tree:put delete, tree:merge, revision
		// checkout/revert/merge, a handler's own cleanup — may remove one.
		return hash.Hash{}, false, nil
	}
	ctx := hctx.mutationContext(path, operation)
	var (
		h  hash.Hash
		ok bool
		cr *store.CascadeResult
	)
	if cw, ok2 := hctx.LocationIndex.(store.ContextualWriter); ok2 {
		h, ok, cr = cw.RemoveWithContext(path, ctx)
	} else {
		h, ok = hctx.LocationIndex.Remove(path)
	}
	if ok {
		hctx.forgetCapBinding(h)
	}
	return h, ok, cr
}

// RevokeCapability is the one way a capability is revoked at this peer (core
// rev 3 S-7: markers are the sole revocation authority). It writes the
// system/capability/revocation marker at RevocationsRoot/{hex(token)}, copying
// the revoked capability's expires_at when the capability resolves (store,
// then the envelope's included) and recording revoked_by — the caller, or this
// peer when no caller is attached (a handler's own decision).
//
// Grow-only and idempotent: if the token already has a marker, that marker is
// returned unchanged and nothing is written — the first revocation stands.
// Every revoking operation (capability:revoke, a role unassign or exclude, an
// identity cascade) MUST come through here; unbinding a capability's storage
// path revokes nothing, because a path is an index.
// WithdrawSignature records the request author's withdrawal of its own
// signature on the multi-granter root `root` (core rev 5 S-7, §3.6), at
// WithdrawalsRoot/{hex(root)}/{hex(author)}, as a system/capability/withdrawal
// {token, signer, revoked_at, expires_at?} — expires_at is the root's.
// Grow-only and idempotent, like a marker. It removes ONE signature from the
// root's count; the root dies only when fewer than `threshold` remain.
func (hctx *HandlerContext) WithdrawSignature(root hash.Hash) (types.CapabilityWithdrawalData, error) {
	if hctx.Store == nil || hctx.LocationIndex == nil || hctx.AuthorHash.IsZero() {
		return types.CapabilityWithdrawalData{}, errors.New("withdraw: no store, tree or author in this context")
	}
	path := capability.WithdrawalPathFor(root, hctx.AuthorHash)
	if cur, bound := hctx.LocationIndex.Get(path); bound {
		if ent, ok := hctx.Store.Get(cur); ok {
			var existing types.CapabilityWithdrawalData
			if err := ecf.Decode(ent.Data, &existing); err == nil {
				return existing, nil
			}
		}
		return types.CapabilityWithdrawalData{Token: root, Signer: hctx.AuthorHash}, nil
	}
	rec := types.CapabilityWithdrawalData{
		Token:     root,
		Signer:    hctx.AuthorHash,
		RevokedAt: capability.FreshnessNow(),
	}
	if capEnt, ok := hctx.resolveEntity(root); ok {
		if capData, err := types.CapabilityTokenDataFromEntity(capEnt); err == nil && capData.ExpiresAt != nil {
			exp := *capData.ExpiresAt
			rec.ExpiresAt = &exp
		}
	}
	ent, err := rec.ToEntity()
	if err != nil {
		return types.CapabilityWithdrawalData{}, fmt.Errorf("withdraw: build record: %w", err)
	}
	if _, err := hctx.Store.Put(ent); err != nil {
		return types.CapabilityWithdrawalData{}, fmt.Errorf("withdraw: store record: %w", err)
	}
	if _, err := hctx.TreeSet(path, ent.ContentHash, capability.RevokeTreeOperation); err != nil {
		return types.CapabilityWithdrawalData{}, fmt.Errorf("withdraw: bind record at %s: %w", path, err)
	}
	return rec, nil
}

func (hctx *HandlerContext) RevokeCapability(token hash.Hash, reason string) (types.CapabilityRevocationData, error) {
	if hctx.Store == nil || hctx.LocationIndex == nil {
		return types.CapabilityRevocationData{}, errors.New("revoke: no store or tree in this context")
	}
	if token.IsZero() {
		return types.CapabilityRevocationData{}, errors.New("revoke: zero token hash")
	}
	path := capability.RevocationPathFor(token)
	if cur, bound := hctx.LocationIndex.Get(path); bound {
		if ent, ok := hctx.Store.Get(cur); ok {
			var existing types.CapabilityRevocationData
			if err := ecf.Decode(ent.Data, &existing); err == nil {
				return existing, nil
			}
		}
		// A bound marker this peer cannot read still revokes (the predicate
		// reads presence); report it rather than overwrite it.
		return types.CapabilityRevocationData{Token: token}, nil
	}
	marker := types.CapabilityRevocationData{
		Token:     token,
		Reason:    reason,
		RevokedAt: capability.FreshnessNow(),
		RevokedBy: hctx.AuthorHash,
	}
	if marker.RevokedBy.IsZero() {
		marker.RevokedBy = hctx.LocalIdentityHash
	}
	if marker.RevokedBy.IsZero() {
		// Core rev 8 R-h: revoked_by is required; a marker that cannot name
		// its revoker is not written.
		return types.CapabilityRevocationData{}, errors.New("revoke: no revoker to name (no author and no local identity)")
	}
	marker.ExpiresAt = hctx.chainEarliestExpiry(token)
	markerEnt, err := marker.ToEntity()
	if err != nil {
		return types.CapabilityRevocationData{}, fmt.Errorf("revoke: build marker: %w", err)
	}
	if _, err := hctx.Store.Put(markerEnt); err != nil {
		return types.CapabilityRevocationData{}, fmt.Errorf("revoke: store marker: %w", err)
	}
	if _, err := hctx.TreeSet(path, markerEnt.ContentHash, capability.RevokeTreeOperation); err != nil {
		return types.CapabilityRevocationData{}, fmt.Errorf("revoke: bind marker at %s: %w", path, err)
	}
	return marker, nil
}

// chainEarliestExpiry is a marker's expires_at (core rev 5 S-7): the earliest
// expires_at on the revoked capability's chain, because the chain dies when
// its first link does; nil only if no link has one. Links resolve from the
// store, then `included` (bound to their content hash). A link that does not
// resolve ends the walk: the minimum over the links found is never earlier
// than the true one, so the marker is kept at least as long as it must be.
func (hctx *HandlerContext) chainEarliestExpiry(token hash.Hash) *uint64 {
	var earliest *uint64
	seen := map[hash.Hash]struct{}{}
	for h := token; ; {
		if _, dup := seen[h]; dup || len(seen) >= 64 {
			return earliest
		}
		seen[h] = struct{}{}
		ent, ok := hctx.resolveEntity(h)
		if !ok || ent.ContentHash != h {
			return earliest
		}
		data, err := types.CapabilityTokenDataFromEntity(ent)
		if err != nil {
			return earliest
		}
		if data.ExpiresAt != nil && (earliest == nil || *data.ExpiresAt < *earliest) {
			exp := *data.ExpiresAt
			earliest = &exp
		}
		if data.Parent == nil {
			return earliest
		}
		h = *data.Parent
	}
}

// resolveEntity finds an entity by hash in the content store, then in the
// envelope's included map.
func (hctx *HandlerContext) resolveEntity(h hash.Hash) (entity.Entity, bool) {
	if hctx.Store != nil {
		if ent, ok := hctx.Store.Get(h); ok {
			return ent, true
		}
	}
	if hctx.Included != nil {
		if ent, ok := hctx.Included[h]; ok {
			return ent, true
		}
	}
	return entity.Entity{}, false
}

// ErrSignatureUnverified is returned by TreeSet for a binding at a V7 §3.5
// invariant-pointer signature path of anything but a signature, by that
// path's signer, over that path's target, that verifies (core rev 3 S-10).
var ErrSignatureUnverified = errors.New("a signature slot binds only a signature that verifies for that signer and target")

// ErrSignatureSlotTaken is returned by TreeSet for a binding that would
// displace a verified signature at its slot (core rev 3 S-10: "a verified
// binding is never displaced").
var ErrSignatureSlotTaken = errors.New("signature slot already holds a verified signature")

// refuseUnverifiedSignatureSet is core rev 3 S-10's verify-before-bind at
// the one choke point every handler bind goes through — so tree:put, merge,
// revision checkout and every handler are covered, not only envelope ingest
// (H-11). A slot holding a signature that does not verify is reclaimed by one
// that does; a verified binding is never displaced.
func (hctx *HandlerContext) refuseUnverifiedSignatureSet(path string, h hash.Hash) error {
	signer, target, ok := capability.SignatureSlot(path, hctx.LocalPeerID.String())
	if !ok {
		return nil
	}
	// What is bound is the durable index's answer, never the request
	// overlay's (core rev 7 R-1): a request-scoped signature reads as bound
	// through the overlay, and is not.
	cur, bound := store.DurableIndex(hctx.LocationIndex).Get(path)
	if bound && cur == h {
		return nil
	}
	if !capability.SignatureVerifiesAtSlot(hctx.Store, h, signer, target) {
		return ErrSignatureUnverified
	}
	if bound && capability.SignatureVerifiesAtSlot(hctx.Store, cur, signer, target) {
		return ErrSignatureSlotTaken
	}
	return nil
}

// ErrPeerRevocationRefused is returned by TreeSet for a binding under
// system/peer/revocations/ that is not the revoked key's own verified
// self-revocation, or that would overwrite one (core rev 3 S-9).
var ErrPeerRevocationRefused = errors.New("a peer revocation binds only the key's own verified self-revocation, once")

// refusePeerRevocationSet is S-9's acceptance rule at the choke point: the
// self-revocation set binds only a system/peer/revocation signed by the key
// it revokes, and is grow-only (no overwrite; TreeRemove refuses removal).
//
// Held, deliberately: S-9 says a revocation is "accepted from anywhere …
// by tree:put at its path from any caller". Identities are free, so that
// admits unbounded, permanent state (go ROUTING-2026-10-06-e §3.1, asked of
// arch). Until it is ruled, a write here goes through ordinary tree
// authorization — the caller's capability must cover the path — and this
// guard only adds what any accepted revocation must satisfy.
func (hctx *HandlerContext) refusePeerRevocationSet(path string, h hash.Hash) error {
	if !capability.IsPeerRevocationPath(path, hctx.LocalPeerID.String()) {
		return nil
	}
	cur, bound := hctx.LocationIndex.Get(path)
	if bound && cur == h {
		return nil
	}
	if bound || !capability.PeerRevocationBindable(hctx.Store, hctx.LocationIndex, path, hctx.LocalPeerID.String(), h) {
		return ErrPeerRevocationRefused
	}
	return nil
}

// ErrRevocationMarkerImmutable is returned by TreeSet for a write under the
// local revocation set by anything other than `revoke` (core rev 2 S-7).
var ErrRevocationMarkerImmutable = errors.New("revocation markers are grow-only: written only by revoke, never overwritten or unbound")

// refuseMarkerSet enforces S-7's grow-only revocation set at the one choke
// point every handler bind goes through. `revoke` may write; any other
// operation may only re-bind a marker to the hash it already has (a no-op a
// merge or checkout of an unchanged subtree produces) and is otherwise refused.
func (hctx *HandlerContext) refuseMarkerSet(path string, h hash.Hash, operation string) error {
	if !capability.IsRevocationMarkerPath(path, hctx.LocalPeerID.String()) {
		return nil
	}
	cur, bound := hctx.LocationIndex.Get(path)
	if bound && cur == h {
		return nil
	}
	// Core rev 3 S-7: revoke writes a marker where none is bound; even revoke
	// never overwrites one (the first revocation stands — RevokeCapability
	// returns it).
	if operation == capability.RevokeTreeOperation && !bound {
		return nil
	}
	return ErrRevocationMarkerImmutable
}

// recordCapBinding registers (capHash → path) in the capability index if the
// bound entity is a system/capability/token. Non-cap binds are ignored.
func (hctx *HandlerContext) recordCapBinding(path string, h hash.Hash) {
	if hctx.CapabilityIndex == nil || hctx.Store == nil {
		return
	}
	ent, ok := hctx.Store.Get(h)
	if !ok || ent.Type != types.TypeCapToken {
		return
	}
	hctx.CapabilityIndex.Record(h, path)
}

// forgetCapBinding drops the capability-index record for an unbound entity if
// it was a system/capability/token.
func (hctx *HandlerContext) forgetCapBinding(h hash.Hash) {
	if hctx.CapabilityIndex == nil || hctx.Store == nil {
		return
	}
	ent, ok := hctx.Store.Get(h)
	if !ok || ent.Type != types.TypeCapToken {
		return
	}
	hctx.CapabilityIndex.Forget(h)
}

// mutationContext builds a MutationContext for a specific tree write.
// Capability selection follows the three authorization modes:
//   - Caller-authorized: caller capability covers the write path → use it
//   - Handler-authorized: caller capability absent or doesn't cover path → handler grant
//   - Autonomous: no caller capability → handler grant
func (hctx *HandlerContext) mutationContext(writePath, operation string) *store.MutationContext {
	ctx := &store.MutationContext{
		AuthorHash:     hctx.AuthorHash,
		HandlerPattern: hctx.HandlerPattern,
		Operation:      operation,
	}
	ctx.CapabilityHash = hctx.selectCapability(writePath, operation)
	// CallerCapabilityHash is only stored when it differs from CapabilityHash
	// (W6) — i.e., handler-authorized writes within externally-triggered chains.
	// Absent when redundant (caller-authorized, where capability IS the caller's
	// grant) and absent for autonomous operations (no external caller).
	if !hctx.CallerCapability.ContentHash.IsZero() && hctx.CallerCapability.ContentHash != ctx.CapabilityHash {
		ctx.CallerCapabilityHash = hctx.CallerCapability.ContentHash
	}
	if hctx.Bounds != nil {
		ctx.ChainID = hctx.Bounds.ChainID
		ctx.ParentChainID = hctx.Bounds.ParentChainID
		ctx.CascadeDepth = hctx.Bounds.CascadeDepth
	}
	return ctx
}

// selectCapability determines which capability authorized a specific write.
// If the caller's capability covers the write path, return it (caller-authorized).
// Otherwise return the handler's own grant (handler-authorized / autonomous).
func (hctx *HandlerContext) selectCapability(writePath, operation string) hash.Hash {
	if !hctx.CallerCapability.ContentHash.IsZero() {
		// Check if the caller's capability actually covers this write path
		// for the specific operation being performed.
		capData, err := types.CapabilityTokenDataFromEntity(hctx.CallerCapability)
		if err == nil && capability.CheckPathPermission(operation, writePath, capData, hctx.HandlerPattern, hctx.LocalPeerID, hctx.LocalPeerID) {
			return hctx.CallerCapability.ContentHash
		}
	}
	// Caller capability absent or doesn't cover this path — handler's own authority.
	return hctx.HandlerGrant.ContentHash
}

// persistSignerIdentity makes a bound signature verifiable after the request
// that bound it (core rev 7 R-1): the signer's system/peer is stored durably
// with it. Landed §6.5's ingestion persisted every system/peer an envelope
// carried; under R-1 nothing an inbound EXECUTE carries is persisted on
// receipt, so a handler that binds a signature as its authorized effect
// stores what verifying it later reads.
func (hctx *HandlerContext) persistSignerIdentity(path string, h hash.Hash) {
	if _, _, ok := capability.SignatureSlot(path, hctx.LocalPeerID.String()); !ok || hctx.Store == nil {
		return
	}
	sigEnt, ok := hctx.Store.Get(h)
	if !ok {
		return
	}
	sd, err := types.SignatureDataFromEntity(sigEnt)
	if err != nil {
		return
	}
	durable := store.DurableContent(hctx.Store)
	if durable.Has(sd.Signer) {
		return
	}
	if id, ok := hctx.Store.Get(sd.Signer); ok && id.Type == types.TypePeer && id.ContentHash == sd.Signer {
		_, _ = durable.Put(id)
	}
}
