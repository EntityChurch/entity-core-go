package continuation

import (
	"context"
	"sync"
	"time"

	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"
)

const handlerPattern = "system/continuation"

// Handler implements the system/continuation handler with advance, resume, and
// abandon operations (spec §3.3–3.7).
type Handler struct {
	mu        sync.Mutex
	joinLocks map[string]*sync.Mutex // per-join-path serialization

	// markerRetentionMs is the §3.10 chain-error marker retention window.
	// RetainMarkersForever (0) disables collection. See marker_collect.go.
	markerRetentionMs uint64
	// chainTTLSeed is the uniform ttl seeded into a root chain's bounds.
	// See WithChainTTLSeed.
	chainTTLSeed uint64
	// lastCollect throttles the bind-time sweep.
	lastCollect time.Time

	// joinPaths tracks deadline-carrying joins for the §4 completion sweep,
	// and lastJoinSweep throttles it. See join_completion.go.
	joinPaths     map[string]struct{}
	lastJoinSweep time.Time
}

// HandlerOption configures a continuation Handler.
type HandlerOption func(*Handler)

// WithMarkerRetention sets the DEPLOY-TIME DEFAULT chain-error marker retention
// window in milliseconds (§3.10 / v1.23 §3.4 A.1).
//
// This is overridden at runtime by the operator's tree config —
// system/config/chain-errors → retention_ms (MarkerRetentionConfigPath /
// MarkerRetentionField), the v1.23 canonical knob — whenever that entity is
// present, including an explicit 0 to turn collection off. This option is the
// fallback when the operator has set nothing there.
//
// Pass RetainMarkersForever to keep every marker: the tree IS the event log,
// and an operator who wants the whole history is entitled to it. The default
// is bounded (DefaultMarkerRetentionMs, 24h) because marker BINDING is a MUST,
// so unbounded growth must not be what you get by doing nothing.
func WithMarkerRetention(ms uint64) HandlerOption {
	return func(h *Handler) { h.markerRetentionMs = ms }
}

// WithChainTTLSeed sets the uniform ttl seeded into a root continuation chain
// (types.DefaultChainTTL by default).
//
// This is the operator counterpart to the dispatcher's MaxChainDepth: the two
// bounds are meant to be tuned together, because what matters is the RATIO
// between them, not either number alone. chain_depth counts causal advancement
// levels; ttl is decremented by every dispatch, including the internal
// sub-dispatches a single advancement makes. So seed/ceiling is roughly "how
// many dispatch operations one causal level may spend before the resource
// backstop fires instead of the deterministic depth brake."
//
// Raising this alone widens the resource allowance; to change how LONG a chain
// may get, move the dispatcher's MaxChainDepth. Setting it below the depth
// ceiling re-creates the confound this seed exists to remove (ttl fires first
// and masks the depth brake), so keep seed > ceiling.
func WithChainTTLSeed(ttl uint64) HandlerOption {
	return func(h *Handler) { h.chainTTLSeed = ttl }
}

// NewHandler creates a new continuation handler.
func NewHandler(opts ...HandlerOption) *Handler {
	h := &Handler{
		joinLocks:         make(map[string]*sync.Mutex),
		markerRetentionMs: DefaultMarkerRetentionMs,
		chainTTLSeed:      types.DefaultChainTTL,
	}
	for _, opt := range opts {
		opt(h)
	}
	return h
}

func (h *Handler) Name() string { return "continuations" }

// Manifest returns the handler's self-description.
func (h *Handler) Manifest() types.HandlerManifestData {
	return types.HandlerManifestData{
		Pattern: handlerPattern,
		Name:    "continuations",
		Operations: map[string]types.HandlerOperationSpec{
			"install": {InputType: types.TypeContinuation, OutputType: types.TypeContinuationInstallResult},
			"advance": {InputType: types.TypeContinuationAdvanceRequest},
			"resume":  {InputType: types.TypeContinuationResumeRequest},
			"abandon": {InputType: types.TypeContinuationAbandonRequest},
		},
		// Core post-0.8.3.25 rev 14 S-15 deletes the default self-grant, so
		// this reach is declared, and why it is this wide is said here.
		//
		// The grant is never the AUTHORITY for a dispatch: advance dispatches
		// under the continuation's dispatch_capability (WithCapability, §3.6b)
		// and resume under the resumer's capability (resume.go). It is read in
		// one place — landed §5.2 E1 (0.8.2.19, outbound_authz.go) gates
		// dimensions 1–3 of every OUTBOUND sub-dispatch on the executing
		// handler's own grant, even when a credential is presented. A
		// continuation dispatches whatever its installer authorized, so a
		// narrower grant here refuses every cross-peer continuation. Peers is
		// left absent: a target-minted credential relaxes it (E1).
		//
		// Routed to arch with revision 14's report: under rev 14 E1 makes this
		// grant a ceiling in all but name. The one path where it is authority
		// is a resume with no presented capability — the peer's own act.
		InternalScope: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"*"}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
			Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
		}},
	}
}

// RegisterTypes registers continuation-specific types into the registry.
// The continuation types are already registered in RegisterCoreTypes;
// this handler doesn't introduce additional handler-specific types.
func (h *Handler) RegisterTypes(r *types.TypeRegistry) {}

// Handle dispatches to the appropriate operation.
func (h *Handler) Handle(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	switch req.Operation {
	case "install":
		return h.handleInstall(ctx, req)
	case "advance":
		return h.handleAdvance(ctx, req)
	case "resume":
		return h.handleResume(ctx, req)
	case "abandon":
		return h.handleAbandon(ctx, req)
	default:
		return handler.NewErrorResponse(501, "unsupported_operation",
			"continuation handler does not support operation: "+req.Operation)
	}
}
