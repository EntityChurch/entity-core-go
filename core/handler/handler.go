package handler

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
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

// DeclaresNoScope reports whether h is a compiled handler that declares no
// scope: no manifest, or a manifest with no internal_scope. Such a handler
// receives no grant (core post-0.8.3.25 B-2). False for nil (entity-native).
func DeclaresNoScope(h Handler) bool {
	if h == nil {
		return false
	}
	mp, ok := h.(ManifestProvider)
	return !ok || len(mp.Manifest().InternalScope) == 0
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
// normative in V7 v7.46).
const StatusAccepted uint = 202

// StatusConflict — 409 is in V7 §3.3's reserved set (duplicate_request_id /
// path_exists).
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
	// CallerCapabilityOverride re-roots the chain initiator for this
	// dispatch and everything below it: the child's CallerCapability (its
	// checks' authority) and its PropagatedCallerCapability (attribution) both
	// become this capability.
	//
	// Without it the initiator propagates unchanged for attribution only, and
	// every check at the child runs under the sub-dispatch's authority (the
	// explicit Capability, else the dispatching handler's grant; -C
	// Amendment 6 row 64). A continuation advance re-roots:
	// EXTENSION-CONTINUATION §3.6b [MUST] makes the advance a NEW CHAIN ROOT
	// running under its own `dispatch_capability`, the standing capability a
	// principal armed (§6.8 row 1), and forbids the onward dispatch running
	// under the authority of the delivery that triggered it.
	//
	// Zero value = no re-root (every other dispatch site).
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
	// OpenConnectionOnly adds the dial-only mark to this sub-request (see
	// WithOpenConnectionOnly): it and every sub-dispatch below it open no
	// connection. Go's SDK option, never on the wire. A handler may add it;
	// nothing removes it.
	OpenConnectionOnly bool
	// StoredCapability marks Capability as STORED authority: a capability
	// this request did not carry and the wire-entry verify_request never saw
	// — a continuation's dispatch_capability, accepted at install and wielded
	// later (EXTENSION-CONTINUATION §3.6 step 5, §4.2, §4.3). The dispatcher
	// then verifies it as ENTITY-CORE-PROTOCOL §5.2 verifies a presented
	// capability, against IncludedChain: chain, signatures and a root this
	// peer recognizes, scope, every link's validity, every link's revocation.
	// See WithStoredCapability.
	StoredCapability bool
	// DeliverToken is a result deliver_token already minted for DeliverTo
	// through HandlerContext.MintDeliverToken. The dispatcher presents it
	// instead of minting one, after checking it is the token it would have
	// minted (EXTENSION-CONTINUATION §3.6a). It lets a handler whose dispatch
	// consumes state mint before it consumes, so a mint that refuses leaves
	// the state in place: a resume (CONTINUATION §3.7 R4, resume draft DRAFT 1).
	// Nil (the ordinary case): the dispatcher mints at dispatch.
	DeliverToken *DeliverToken
}

// DeliverToken is a minted result deliver_token (EXTENSION-CONTINUATION
// §3.6a) and the two entities that travel with it in `included`: its
// signature and the granter's identity.
type DeliverToken struct {
	Capability entity.Entity
	Signature  entity.Entity
	Identity   entity.Entity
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

// WithStoredCapability presents cap as the dispatched EXECUTE's capability
// AND asks the dispatcher to verify it (ExecuteOpts.StoredCapability). Use it
// for authority that outlives the request that carried it, so it can expire
// or be revoked between being stored and being wielded; a capability the
// current request carried was verified at entry and takes WithCapability.
// Pair it with WithIncludedChain carrying the chain bundle
// (capability.CollectChainBundle): the verification reads only that.
func WithStoredCapability(cap entity.Entity) ExecuteOption {
	return func(o *ExecuteOpts) { o.Capability = cap; o.StoredCapability = true }
}

// WithDeliverTo attaches a delivery spec to the dispatched EXECUTE.
func WithDeliverTo(spec *types.DeliverySpec) ExecuteOption {
	return func(o *ExecuteOpts) { o.DeliverTo = spec }
}

// WithDeliverToken presents a deliver_token minted by
// HandlerContext.MintDeliverToken for this dispatch's deliver_to. See
// ExecuteOpts.DeliverToken.
func WithDeliverToken(t DeliverToken) ExecuteOption {
	return func(o *ExecuteOpts) { o.DeliverToken = &t }
}

// WithCallerCapability re-roots the propagated chain initiator for this
// dispatch. See ExecuteOpts.CallerCapabilityOverride — set by continuation
// advance per EXTENSION-CONTINUATION §3.6b.
func WithCallerCapability(cap entity.Entity) ExecuteOption {
	return func(o *ExecuteOpts) { o.CallerCapabilityOverride = cap }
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

// The transport's codes (ENTITY-CORE-PROTOCOL §6.12): the caller-side answer
// to a request whose send failed over a session believed open. Its outcome is
// unknown (§6.11(c)): the target may have admitted it.
const (
	CodeConnectionBroken = "connection_broken"
	CodeRecvTimeout      = "recv_timeout"
)

// TransportError is a remote dispatch whose send failed: the transport closed
// before a response (connection_broken) or the per-request deadline fired
// first (recv_timeout). Nothing resends it (§6.11(c)): its outcome is
// unknown, so a resend is the caller's, as a new request. It stays a Go error, so a
// caller that only asks err != nil sees what it always saw; one that answers
// on it reads the code with TransportErrorCode.
type TransportError struct {
	Code string // CodeConnectionBroken or CodeRecvTimeout
	Err  error
}

func (e *TransportError) Error() string { return e.Code + ": " + e.Err.Error() }
func (e *TransportError) Unwrap() error { return e.Err }

// TransportErrorCode returns the §6.12 code err carries when it is a failed
// send, and false for any other error.
func TransportErrorCode(err error) (string, bool) {
	var te *TransportError
	if errors.As(err, &te) && te.Code != "" {
		return te.Code, true
	}
	return "", false
}

// DispatchOrigin says whose act a dispatch is (core -C Amendment 1, §6):
// the peer's own only when the peer itself started it, and a property the
// dispatch carries, never one inferred from a capability being absent. The
// zero value is a caller's request, so a context nobody marked fails closed.
type DispatchOrigin uint8

const (
	// OriginRequest is a dispatch at a principal's request: the wire, an SDK
	// entry, a carried EXECUTE, a delivery acting for a subscriber.
	OriginRequest DispatchOrigin = iota
	// OriginPeer is the peer's own act: startup, local configuration, a
	// handler it registers itself, or completing an act of its own.
	OriginPeer
)

// PeerOwnAct reports the peer's own act: no capability presented, and the
// dispatch marked OriginPeer. A presented capability is always a caller's
// request, whatever the origin says.
func (hctx *HandlerContext) PeerOwnAct() bool {
	return hctx.CallerCapability.ContentHash.IsZero() && hctx.Origin == OriginPeer
}

// Passing is the entries check_permission passed for this request, in
// order: PassingGrants, or MatchingGrant alone for a context built before
// PassingGrants existed (a test's literal context). A zero-valued
// MatchingGrant, which the peer's own act carries, passed nothing: nil.
func (hctx *HandlerContext) Passing() []types.GrantEntry {
	if hctx == nil {
		return nil
	}
	if hctx.PassingGrants != nil {
		return hctx.PassingGrants
	}
	if hctx.MatchingGrant == nil || grantEntryZero(*hctx.MatchingGrant) {
		return nil
	}
	return []types.GrantEntry{*hctx.MatchingGrant}
}

func grantEntryZero(g types.GrantEntry) bool {
	return len(g.Operations.Include) == 0 && len(g.Handlers.Include) == 0 && len(g.Resources.Include) == 0 &&
		g.Peers == nil && len(g.Constraints) == 0 && len(g.Allowances) == 0
}

// NoAuthority reports a dispatch that serves no principal and is not the
// peer's own act. §6.3 row 1 with a null authority: DENY, an absent
// authority has no grants (core -C Amendment 1; H-13).
func (hctx *HandlerContext) NoAuthority() bool {
	return hctx.CallerCapability.ContentHash.IsZero() && hctx.Origin != OriginPeer
}

// noAuthorityResponse is the refusal for NoAuthority.
func noAuthorityResponse(path string) *Response {
	resp, err := NewErrorResponse(403, "capability_denied",
		"no principal: a dispatch that is not the peer's own act has no authority over "+path)
	if err != nil {
		return &Response{Status: 403}
	}
	return resp
}

// HandlerContext provides the execution environment for handlers.
type HandlerContext struct {
	// Origin says whether this dispatch is the peer's own act (OriginPeer)
	// or at a principal's request (OriginRequest, the zero value). See
	// PeerOwnAct / NoAuthority. NOT inherited by a sub-dispatch (-C Am. 7
	// §13.1: the peer's own act ends at the root): only the handler a
	// peer-root dispatch reaches runs as OriginPeer, and every dispatch a
	// handler makes is OriginRequest, judged under §5.2 state (b).
	Origin DispatchOrigin
	// CarriedSignatures are the verified signatures this request's
	// `included` carries, by target. They are request-scoped — visible
	// through the overlay — and persisted nowhere: carrying persists nothing,
	// without exception (post-0.8.3.30 C DRAFT 2 item 3). A handler whose
	// operation relies on one later keeps it as its own effect
	// (KeepCarriedSignature).
	CarriedSignatures map[hash.Hash][]CarriedSignature
	// WriteBinds is the set of entities the write in progress binds, set
	// by an operation that binds more than one (tree:merge) for the length
	// of its bind loop, and handed to the hooks each binding runs
	// (store.MutationContext.WriteBinds; companion DRAFT 13 item 42). Nil
	// otherwise.
	WriteBinds map[hash.Hash]struct{}
	// WriteScope is the same write's scope (store.MutationContext.Scope):
	// set alongside WriteBinds, finished by the operation after its last
	// binding. Nil otherwise.
	WriteScope *store.WriteScope
	Author     crypto.PeerID
	AuthorHash hash.Hash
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
	// entity — the identity a handler acts as.
	LocalIdentityHash hash.Hash
	// CallerCapability is the principal capability every check this dispatch
	// runs is judged under: at a wire or SDK entry, the caller's verified
	// capability (§5.2 state (a)); at an in-process sub-dispatch, the
	// sub-dispatch's authority (§5.2 state (b): SubDispatchGrant, the explicit
	// capability the dispatching handler supplied, else its own grant), never
	// the capability propagated from further up the chain (core §6.8
	// *Propagated caller capability is not a dispatch gate*; -C Amendment 6
	// row 64). A continuation's re-root (WithCallerCapability) sets it to the
	// standing capability the principal armed. Zero only on the peer's own
	// act (PeerOwnAct) or at no authority (NoAuthority).
	CallerCapability entity.Entity
	// PropagatedCallerCapability is the chain initiator's capability, carried
	// unchanged down every in-process sub-dispatch for ATTRIBUTION only (§6.8
	// *Context propagation*: the emit pathway's caller_capability). It
	// authorizes nothing, and no check reads it (-C Amendment 6 row 64; gate:
	// TestNoCheckReadsThePropagatedCallerCapability). Zero at an entry, where
	// CallerCapability is the initiator; read it through
	// AttributionCapability.
	PropagatedCallerCapability entity.Entity
	HandlerGrant               entity.Entity
	// SubDispatchGrant is the capability an in-process sub-dispatch's
	// handler-level check ran against (§6.8, which authority the handler-level
	// check runs against): the explicit capability the parent supplied, else
	// the executing (parent) handler's own grant. It is the authority of every
	// check and every act at an in-process sub-dispatch (§5.2 state (b); -C
	// Amendment 6 row 64), and the dispatcher hands it to the child as its
	// CallerCapability too (core -F F17: a register mints under it, never
	// under a null read as the peer's own act). At an SDK entry it is the
	// entry's explicit capability; zero at a wire entry, where the caller's
	// verified capability is the authority.
	SubDispatchGrant entity.Entity
	// ServeBound is §6.8 row 1's ceiling — `ctx.serve_bound` (ENTITY-CORE-PROTOCOL
	// §6.3, 0.8.3.3): how far a caller may DIRECT this handler. It is the manifest's
	// `max_scope` grants when declared, otherwise the handler's own grant
	// (capability.ServeBound). Read by CheckPathCapability (and any row-1 caller-
	// serving access) as the second authority intersected with the caller's
	// capability. Populated by the Dispatcher beside HandlerGrant; nil in manually-
	// built test contexts, in which case CheckPathCapability enforces the caller
	// check alone (a nil ceiling is treated as "no narrower bound known here", not
	// as an all-deny — the ceiling is a narrowing, and an absent one cannot narrow).
	ServeBound []types.GrantEntry
	// ServeBoundOf returns another local handler's serve bound (§6.3
	// `serve_bound`), resolved as the Dispatcher resolves the executing
	// handler's: its manifest's max_scope, else its validated own grant. A
	// check that must give exactly the answer another handler's
	// check_caller_path would (the remote keep's `get P`, post-0.8.3.31-A
	// DRAFT 2 §2.4) reads that handler's bound here, never this one's. Nil, or
	// an error, is "unknown" and the caller refuses: it is never "no ceiling".
	ServeBoundOf func(handlerPattern string) ([]types.GrantEntry, error)
	// ConstraintKeysOf returns the constraint_keys (§3.7) the local handler at
	// handlerPattern declares; nil for one this peer does not hold. Every path
	// check reads the declaration of the handler it checks for (§5.6, -41-C
	// F8). Nil in manually-built test contexts: every handler then declares
	// none, and an entry carrying any constraint is unreadable.
	ConstraintKeysOf func(handlerPattern string) []string
	MatchingGrant    *types.GrantEntry // grant entry that passed CheckPermission (for constraints)
	// PassingGrants is every entry of the presented capability that passed
	// check_permission for this request, in order; MatchingGrant is its first.
	// A handler that reads an entry's terms picks the authorizing entry from
	// these (capability.AuthorizingEntry, core §5.2 as -P DRAFT 3 amends it),
	// never from MatchingGrant alone: an earlier entry that grants less must
	// not hide a later one that grants the access. Read through Passing().
	PassingGrants []types.GrantEntry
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
	// openConnectionOnly is the dial-only mark (OpenConnectionOnly,
	// MarkOpenConnectionOnly): set where a marked dispatch starts and on every
	// sub-request below it, never cleared, never on the wire.
	openConnectionOnly bool
	Included           map[hash.Hash]entity.Entity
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

	// AdmitCarried dispatches a carried EXECUTE as its author's request
	// (EXTENSION-INBOX §3.2a step 5): §5.2 verify_request from the address
	// gate on, skipping only session authorship. env's root is the EXECUTE.
	// It returns the EXECUTE_RESPONSE status; a result is delivered by the
	// EXECUTE's own deliver_to, never returned to the depositor. Nil when the
	// dispatcher wires none.
	AdmitCarried func(ctx context.Context, env entity.Envelope) (status uint, err error)
	// DeliverTokenGrant is the one grant this peer would mint into a result
	// deliver_token for deliverTo (EXTENSION-CONTINUATION §3.6a), so a handler
	// that stores a deliver_to at a caller's request can bound it by the
	// caller's capability (§3.6a v1.27) against exactly what will be minted.
	// Nil when the dispatcher wires none.
	DeliverTokenGrant func(deliverTo *types.DeliverySpec) (types.GrantEntry, error)
	// MintDeliverToken mints now the result deliver_token a dispatch of uri
	// with opts (which carry WithDeliverTo) would carry, as the dispatcher
	// mints it at dispatch: granted to the peer that services uri, bounded by
	// the dispatch window of the capability opts present (§3.6a). It answers
	// the refusal the dispatcher would. Present the token with
	// WithDeliverToken. Nil when the dispatcher wires none.
	MintDeliverToken func(uri string, opts ...ExecuteOption) (DeliverToken, *Response)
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
	subject, err := resourceSubject(hctx.EffectiveTargets())
	if err == nil {
		return subject, nil
	}
	msg := map[error]string{
		ErrPathRequired:      op + " requires a resource target path",
		ErrAmbiguousResource: op + " requires exactly one effective resource target",
		ErrMalformedResource: op + " requires a concrete resource path, not a pattern or a listing: " + subject,
	}[err]
	resp, rerr := NewErrorResponse(400, err.Error(), msg)
	if rerr != nil {
		return "", &Response{Status: 400}
	}
	return "", resp
}

// resourceSubject is §3.3's cardinality rule on an effective target list,
// its one statement (ResourceSubject, KeepAtCallersRequest): empty →
// ErrPathRequired, more than one → ErrAmbiguousResource, a single pattern →
// ErrMalformedResource (returned with the pattern, for the message), and so
// is a single target ending in / (-E E7).
func resourceSubject(eff []string) (string, error) {
	switch {
	case len(eff) == 0:
		return "", ErrPathRequired
	case len(eff) > 1:
		return "", ErrAmbiguousResource
	case capability.IsPattern(eff[0]), strings.HasSuffix(eff[0], "/"):
		// A trailing / names a listing, never a binding (§1.4): not a
		// concrete path (post-0.8.4 -E E7).
		return eff[0], ErrMalformedResource
	}
	return eff[0], nil
}

// CheckPathCapability performs a Level 2 capability check for the given
// operation and path against the CALLER'S capability ALONE. Returns a 403 error
// response if the caller's capability does not cover the path, or nil if the
// check passes. No capability passes only on the peer's own act (PeerOwnAct);
// on any other dispatch it is 403 (core -C Amendment 1).
//
// This is NOT the §6.8 row-1 serve-bound check — it carries no ceiling. Use it for
// a caller-ENTITLEMENT gate, where the "operation" names a capability permission
// the caller must hold (e.g. registry pin-bindings) rather than a path the handler
// serves on the caller's behalf. For a genuine caller-serving path access (row 1,
// where the handler's own reach must also bound the caller), use CheckCallerPath.
// The row is decided PER ACCESS at the call site, never as a blanket property of a
// helper (§6.8 discriminator, 0.8.2.21; RZ-B).
func (hctx *HandlerContext) CheckPathCapability(operation, path string) *Response {
	if hctx.CallerCapability.ContentHash.IsZero() {
		if hctx.PeerOwnAct() {
			return nil
		}
		return noAuthorityResponse(path)
	}
	capData, err := capability.DecodeCapability(hctx.CallerCapability)
	if err != nil {
		return undecodablePrincipal(path)
	}
	// §5.5a / rev 13 §5: the caller's resources read in its
	// capability's granter frame; an unresolvable granter refuses.
	frame, ferr := hctx.callerGranterFrame(capData)
	if ferr != nil || !capability.CheckPathPermission(operation, path, capData, hctx.HandlerPattern, hctx.LocalPeerID, frame, hctx.constraintKeysOf(hctx.HandlerPattern)...) {
		resp, err := NewErrorResponse(403, "capability_denied",
			"insufficient capability for path: "+path)
		if err != nil {
			return &Response{Status: 403}
		}
		return resp
	}
	return nil
}

// CheckActPath is the path check for an act a handler takes and must bound by
// the authority it runs under (§6.2; B-466): the peer's own act passes, and
// otherwise ActAuthority's capability — the caller's presented capability, or
// absent one the dispatching handler's own grant — must cover operation on
// path. It differs from CheckPathCapability only for a handler's own-behalf
// sub-dispatch, which that check refuses for having no caller before the
// handler's grant is read. An act at no authority is refused.
func (hctx *HandlerContext) CheckActPath(operation, path string) *Response {
	authority, own := hctx.ActAuthority()
	if own {
		return nil
	}
	if authority.ContentHash.IsZero() {
		return noAuthorityResponse(path)
	}
	capData, err := capability.DecodeCapability(authority)
	if err != nil {
		return undecodablePrincipal(path)
	}
	frame, ferr := hctx.callerGranterFrame(capData)
	if ferr != nil || !capability.CheckPathPermission(operation, path, capData, hctx.HandlerPattern, hctx.LocalPeerID, frame, hctx.constraintKeysOf(hctx.HandlerPattern)...) {
		resp, err := NewErrorResponse(403, "capability_denied",
			"insufficient authority for path: "+path)
		if err != nil {
			return &Response{Status: 403}
		}
		return resp
	}
	return nil
}

// CheckCallerPath performs the §6.8 row-1 Level-2 path check for a caller-SERVING
// access (check_caller_path, ENTITY-CORE-PROTOCOL §6.3, 0.8.3.1): the caller's
// capability AND the handler's serve bound (ctx.serve_bound) must BOTH cover the
// path. Returns a 403 error response if either fails, or nil on success. No
// caller capability passes only on the peer's own act (PeerOwnAct).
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
	return hctx.CheckCallerPathIn(hctx.HandlerPattern, operation, path)
}

// CheckCallerPathIn is CheckCallerPath in another extension's frame: a path
// the serving handler derives in a namespace another extension owns, reached
// by composition, is checked as THAT extension's operation that makes the
// binding (core §6.3's frame rule; companion DRAFT 14 item 45). IDENTITY's
// create_quorum binds a quorum as system/quorum create, never as
// system/identity create_quorum: otherwise a grant on an IDENTITY operation
// is a second grant of quorum creation that QUORUM's own grants cannot see.
// The ceiling is still the executing handler's serve bound, read in the
// same frame.
func (hctx *HandlerContext) CheckCallerPathIn(handlerPattern, operation, path string) *Response {
	if hctx.CallerCapability.ContentHash.IsZero() {
		if hctx.PeerOwnAct() {
			return nil
		}
		return noAuthorityResponse(path)
	}
	capData, err := capability.DecodeCapability(hctx.CallerCapability)
	if err != nil {
		return undecodablePrincipal(path)
	}
	// §5.5a / rev 13 §5: the principal's resources read in its capability's
	// granter frame (the serve bound keeps the local frame). This passed the
	// local peer until rev 13, so a foreign-granted relative pattern (`app/*`,
	// the granter's app) read as the local peer's. An unresolvable granter
	// refuses (S-10), never falls back.
	frame, ferr := hctx.callerGranterFrame(capData)
	ok := ferr == nil && capability.CheckCallerPathBounded(operation, path, capData, hctx.ServeBound, handlerPattern, hctx.LocalPeerID, frame, hctx.constraintKeysOf(handlerPattern)...)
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

// undecodablePrincipal is the Level 2 refusal for a principal capability that
// is present but does not decode as a system/capability/token. Both path checks
// allowed in that case until 2026-11-12, so a handler that set the propagated
// principal to any other entity before sub-dispatching switched its callee's
// Level 2 check off (keystone ROUTING-2026-11-12-d A-K-12d-3, confirmed at go).
func undecodablePrincipal(path string) *Response {
	resp, err := NewErrorResponse(403, "capability_denied",
		"principal capability does not decode; refusing path: "+path)
	if err != nil {
		return &Response{Status: 403}
	}
	return resp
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
	}
	return cr, err
}

// TreeSetIf is TreeSet, committed only while path holds expected (the zero
// hash: no binding). It is for a write decided from a read of the path, which
// another writer may have changed since (store.ConditionalWriter). A
// mismatch returns *store.CasError and binds nothing. An index that cannot
// write conditionally returns store.ErrConditionalUnsupported: the caller
// needed the condition, so there is no unconditional fallback.
func (hctx *HandlerContext) TreeSetIf(path string, expected, h hash.Hash, operation string) (*store.CascadeResult, error) {
	cw, ok := hctx.LocationIndex.(store.ConditionalWriter)
	if !ok {
		return nil, store.ErrConditionalUnsupported
	}
	cr, err := cw.SetIfWithContext(path, expected, h, hctx.mutationContext(path, operation))
	if err == nil {
		hctx.recordCapBinding(path, h)
		hctx.persistSignerIdentity(path, h)
	}
	return cr, err
}

// TreeRemoveIf is TreeRemove, committed only while path holds expected (the
// zero hash: no binding, and nothing is removed). Errors as TreeSetIf.
func (hctx *HandlerContext) TreeRemoveIf(path string, expected hash.Hash, operation string) (*store.CascadeResult, error) {
	cw, ok := hctx.LocationIndex.(store.ConditionalWriter)
	if !ok {
		return nil, store.ErrConditionalUnsupported
	}
	cr, err := cw.RemoveIfWithContext(path, expected, hctx.mutationContext(path, operation))
	if err == nil && !expected.IsZero() {
		hctx.forgetCapBinding(expected)
	}
	return cr, err
}

// CarriedSignature is one verified signature an envelope's `included`
// carries: its invariant pointer, the signature, and its signer's
// system/peer.
type CarriedSignature struct {
	Path      string
	Signature entity.Entity
	Signer    entity.Entity
}

// KeepCarriedSignature keeps (KeepSignature) the signature by signer over
// target that this request's `included` carries, with the identity it was
// verified under. It reports whether one was carried.
//
// It only LOCATES: the contract is keep's. An operation that creates a signed
// statement calls it for the signers the statement's type entitles, and for
// nobody else (companion DRAFT 4 item 23). The target must already be held:
// store the statement first, then keep.
func (hctx *HandlerContext) KeepCarriedSignature(target, signer hash.Hash) (bool, error) {
	for _, c := range hctx.CarriedSignatures[target] {
		if c.Signer.ContentHash != signer {
			continue
		}
		if _, err := hctx.KeepSignature(c.Signature, c.Signer); err != nil {
			return false, err
		}
		return true, nil
	}
	return false, nil
}

// TreeRemove removes a path from the location index with execution context.
// All handler removals from the tree MUST use this method.
//
// A non-nil error is a store failure: the unbind did not happen, or the store
// could not establish whether anything was bound. It is never an answer of
// absence — (zero, false, nil, nil) is "nothing was bound". A caller that
// answers on the wire returns it (it wraps ecerrors.ErrStorage, so the
// dispatcher answers 500 storage_error; core -K K8).
func (hctx *HandlerContext) TreeRemove(path string, operation string) (hash.Hash, bool, *store.CascadeResult, error) {
	ctx := hctx.mutationContext(path, operation)
	var (
		h   hash.Hash
		ok  bool
		cr  *store.CascadeResult
		err error
	)
	if cw, ok2 := hctx.LocationIndex.(store.ContextualWriter); ok2 {
		h, ok, cr, err = cw.RemoveWithContext(path, ctx)
	} else {
		h, ok, err = hctx.LocationIndex.Remove(path)
	}
	if err != nil {
		return hash.Hash{}, false, nil, ecerrors.Storage("tree remove "+path, err)
	}
	if ok {
		hctx.forgetCapBinding(h)
	}
	return h, ok, cr, nil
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
	}
	markerEnt, err := marker.ToEntity()
	if err != nil {
		return types.CapabilityRevocationData{}, fmt.Errorf("revoke: build marker: %w", err)
	}
	if _, err := hctx.Store.Put(markerEnt); err != nil {
		return types.CapabilityRevocationData{}, ecerrors.Storage("revoke: store marker", err)
	}
	if _, err := hctx.TreeSet(path, markerEnt.ContentHash, capability.RevokeTreeOperation); err != nil {
		return types.CapabilityRevocationData{}, ecerrors.Storage("revoke: bind marker at "+path, err)
	}
	return marker, nil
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

// recordCapBinding registers (capHash → path) in the capability index if the
// bound entity is a system/capability/token. Non-cap binds are ignored.
func (hctx *HandlerContext) recordCapBinding(path string, h hash.Hash) {
	if hctx.CapabilityIndex == nil || hctx.Store == nil {
		return
	}
	// An issuance record (core -K, §5.1) binds the token, but it is the
	// issuer's evidence, not the token's storage path: indexing it would let
	// revoke's index housekeeping unbind it, and a revoked root would then
	// answer capability_denied (no record) ahead of capability_revoked.
	if capability.IsIssuancePath(path) {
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
	if len(hctx.CarriedSignatures) > 0 {
		ctx.KeepCarried = hctx.KeepCarriedSignature
	}
	if binds := hctx.WriteBinds; binds != nil {
		ctx.WriteBinds = func(h hash.Hash) bool { _, ok := binds[h]; return ok }
	}
	ctx.Scope = hctx.WriteScope
	ctx.Supplied = hctx.suppliedByContentHash()
	ctx.PrincipalMay = hctx.principalMay()
	// CallerCapabilityHash is only stored when it differs from CapabilityHash
	// (W6) — i.e., handler-authorized writes within externally-triggered chains.
	// Absent when redundant (caller-authorized, where capability IS the caller's
	// grant) and absent for autonomous operations (no external caller).
	// The initiator is the propagated value (attribution, §6.8), not the
	// sub-dispatch's authority (-C Amendment 6 row 64).
	if initiator := hctx.AttributionCapability(); !initiator.ContentHash.IsZero() && initiator.ContentHash != ctx.CapabilityHash {
		ctx.CallerCapabilityHash = initiator.ContentHash
	}
	if hctx.Bounds != nil {
		ctx.ChainID = hctx.Bounds.ChainID
		ctx.ParentChainID = hctx.Bounds.ParentChainID
		ctx.CascadeDepth = hctx.Bounds.CascadeDepth
	}
	return ctx
}

// suppliedByContentHash returns the request's `included` keyed by the hash
// the peer recomputes: an entry whose map key is not its content hash
// supplies nothing (the -L Amendment 5 item 3 reading of "supplied").
func (hctx *HandlerContext) suppliedByContentHash() func(hash.Hash) (entity.Entity, bool) {
	inc := hctx.Included
	if len(inc) == 0 {
		return nil
	}
	return func(h hash.Hash) (entity.Entity, bool) {
		e, ok := inc[h]
		if !ok || e.ContentHash != h || e.Validate() != nil {
			return entity.Entity{}, false
		}
		return e, true
	}
}

// principalMay snapshots the principal's own authority for a consumer that
// reads the write's event after this request has returned (the local-files
// reverse write, binding-admission §16.1). The capability is decoded and its
// granter frame resolved now, in this request's view; the closure is pure.
// It is the principal's capability alone, as content.Readable asks it, not
// under this handler's serve bound. An undecodable principal, or one whose
// granter does not resolve, may do nothing.
func (hctx *HandlerContext) principalMay() func(handlerPattern, operation, path string) bool {
	deny := func(string, string, string) bool { return false }
	if hctx.CallerCapability.ContentHash.IsZero() {
		if hctx.PeerOwnAct() {
			return func(string, string, string) bool { return true }
		}
		return deny
	}
	capData, err := capability.DecodeCapability(hctx.CallerCapability)
	if err != nil {
		return deny
	}
	frame, err := hctx.callerGranterFrame(capData)
	if err != nil {
		return deny
	}
	local := hctx.LocalPeerID
	return func(handlerPattern, operation, path string) bool {
		return capability.CheckPathPermission(operation, path, capData, handlerPattern, local, frame, hctx.constraintKeysOf(handlerPattern)...)
	}
}

// constraintKeysOf is ConstraintKeysOf, nil when the context has none.
func (hctx *HandlerContext) constraintKeysOf(handlerPattern string) []string {
	if hctx.ConstraintKeysOf == nil {
		return nil
	}
	return hctx.ConstraintKeysOf(handlerPattern)
}

// callerGranterFrame is the peer the caller capability's resource patterns
// canonicalize against: its granter's peer_id, resolved through the request's
// view (§5.5a; S-10: a failed resolution refuses).
func (hctx *HandlerContext) callerGranterFrame(capData types.CapabilityTokenData) (crypto.PeerID, error) {
	if hctx.Store == nil {
		if h, ok := capData.Granter.SingleHash(); ok && !h.IsZero() {
			return "", errors.New("granter unresolvable: no store in this context")
		}
		return hctx.LocalPeerID, nil
	}
	return capability.ResolveGranterPeerID(capData.Granter, hctx.Store, hctx.LocalPeerID)
}

// CallerGranterFrame is the namespace the caller's presented capability's
// resource patterns are read in: its granter's peer_id, resolved through the
// request's view (§5.5a, rev 13 §5). An unresolvable granter is an error,
// never the local frame.
func (hctx *HandlerContext) CallerGranterFrame() (crypto.PeerID, error) {
	capData, err := capability.DecodeCapability(hctx.CallerCapability)
	if err != nil {
		return "", err
	}
	return hctx.callerGranterFrame(capData)
}

// ActAuthority is the authority an act taken at this dispatch runs under, read
// from the dispatch's explicit state (core §5.2: *supplied explicitly, never
// inferred*; §6.2 *Mints at a caller's request*; -F F17; B-466). own is the
// peer's own act (PeerOwnAct), bounded by nothing. At an in-process
// sub-dispatch the authority is the sub-dispatch's (SubDispatchGrant: §5.2
// state (b), the explicit capability the dispatching handler supplied, else
// its own grant), never the propagated caller capability (§6.8; -C Amendment 6
// row 64: the confused-deputy door). Otherwise, at an entry, it is the
// caller's presented capability. The act is bounded by it as §6.2 rules 1–3
// say. A zero authority with own false is an act at no authority: refuse it.
// The author never decides: it says who signed or sent a request, not under
// what authority it runs.
func (hctx *HandlerContext) ActAuthority() (authority entity.Entity, own bool) {
	if hctx.PeerOwnAct() {
		return entity.Entity{}, true
	}
	if !hctx.SubDispatchGrant.ContentHash.IsZero() {
		return hctx.SubDispatchGrant, false
	}
	return hctx.CallerCapability, false
}

// AttributionCapability is the chain initiator's capability, for attribution
// only (§6.8 *Context propagation*; the emit pathway): the propagated value
// at a sub-dispatch, CallerCapability at an entry. It authorizes nothing (-C
// Amendment 6 row 64).
func (hctx *HandlerContext) AttributionCapability() entity.Entity {
	if !hctx.PropagatedCallerCapability.ContentHash.IsZero() {
		return hctx.PropagatedCallerCapability
	}
	return hctx.CallerCapability
}

// AuthorityFrame is the namespace authority's resource patterns are read in:
// its granter's peer_id (§5.5a), resolved as CallerGranterFrame resolves the
// caller's. An authority that does not decode as a capability is an error.
func (hctx *HandlerContext) AuthorityFrame(authority entity.Entity) (crypto.PeerID, error) {
	capData, err := capability.DecodeCapability(authority)
	if err != nil {
		return "", err
	}
	return hctx.callerGranterFrame(capData)
}

// selectCapability determines which capability authorized a specific write.
// If the caller's capability covers the write path, return it (caller-authorized).
// Otherwise return the handler's own grant (handler-authorized / autonomous).
func (hctx *HandlerContext) selectCapability(writePath, operation string) hash.Hash {
	if !hctx.CallerCapability.ContentHash.IsZero() {
		// Check if the caller's capability actually covers this write path
		// for the specific operation being performed.
		capData, err := capability.DecodeCapability(hctx.CallerCapability)
		if err == nil {
			if frame, ferr := hctx.callerGranterFrame(capData); ferr == nil && capability.CheckPathPermission(operation, writePath, capData, hctx.HandlerPattern, hctx.LocalPeerID, frame, hctx.constraintKeysOf(hctx.HandlerPattern)...) {
				return hctx.CallerCapability.ContentHash
			}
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
