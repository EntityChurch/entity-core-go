package subscription

import (
	"context"

	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"
)

const handlerPattern = "system/subscription"

// Handler implements handler.Handler for the system/subscription handler.
// Subscribe and unsubscribe operations are routed to the Engine.
type Handler struct {
	engine *Engine
}

// NewHandler creates a subscription handler backed by the given engine.
func NewHandler(engine *Engine) *Handler {
	return &Handler{engine: engine}
}

func (h *Handler) Name() string { return "subscriptions" }

// Manifest returns the handler's self-description per spec §3.1.
func (h *Handler) Manifest() types.HandlerManifestData {
	return types.HandlerManifestData{
		Pattern: handlerPattern,
		Name:    "subscriptions",
		Operations: map[string]types.HandlerOperationSpec{
			"subscribe":   {InputType: types.TypeSubscriptionRequest},
			"unsubscribe": {InputType: types.TypeSubscriptionCancel},
		},
		// Core post-0.8.3.25 rev 14 S-15: no default self-grant. The engine
		// delivers a notification as `receive` at the deliver_to URI the
		// subscriber named (and was authorized to name at subscribe), under
		// this handler's own grant (delivery.go). That is the whole reach.
		InternalScope: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"*"}},
			Operations: types.CapabilityScope{Include: []string{"receive"}},
			Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
		}, {
			// The engine's own code (core -C Am. 8 §14): a lost marker and
			// the marker sweep (CONTINUATION §3.10), and the removal of a
			// subscription it terminates.
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Operations: types.CapabilityScope{Include: []string{"put"}},
			Resources:  types.CapabilityScope{Include: []string{"system/runtime/chain-errors/*", "system/subscription/*"}},
		}},
		// The serve bound: include_payload reads the subscribed entity for a
		// caller, checked as tree:get, and a notification's hashes and uri
		// are disclosed under tree:get (handler.go decideDisclosure). get
		// only, as SUBSCRIPTION declares it: the tree handler has no `list`
		// (A-67 §14.1, G-20d-3). A bound confers nothing; it is intersected
		// with the subscriber's token (rev 14 §5).
		MaxScope: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
			Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
		}},
	}
}

// RegisterTypes registers subscription-specific types into the registry.
// Note: subscription types are already registered in RegisterCoreTypes with
// semantic type overrides (pattern/deliver_uri → system/tree/path). Do not
// re-register here.
func (h *Handler) RegisterTypes(r *types.TypeRegistry) {}

// Handle dispatches to the appropriate operation.
func (h *Handler) Handle(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	switch req.Operation {
	case "subscribe":
		return h.engine.HandleSubscribe(ctx, req)
	case "unsubscribe":
		return h.engine.HandleUnsubscribe(ctx, req)
	default:
		return handler.NewErrorResponse(501, "unsupported_operation",
			"subscription handler does not support operation: "+req.Operation)
	}
}

// Register registers the subscription handler with a handler registry.
func Register(reg *handler.Registry, engine *Engine) *Handler {
	h := NewHandler(engine)
	reg.Register(handlerPattern, h)
	return h
}
