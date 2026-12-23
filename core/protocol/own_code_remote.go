package protocol

import (
	"context"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// OwnCodeRemoteExecute sends one request a handler's own code makes to
// another peer: a lookup, a cleanup or a notice that runs with no dispatch of
// its own above it (core -C Amendment 8 §14). The executing handler is the
// one at pattern, so its grant is the §6.8 / §5.2 outbound gate
// (authorizeOutboundSubdispatch), exactly as for a sub-dispatch from inside
// that handler: the grant answers WHAT, and presented, a credential the
// target minted for this peer (the grant it delivered on connect,
// peer.HeldGrant), relaxes only WHERE. presented rides as the EXECUTE's
// capability, with chain in included; absent, the connection's capability
// does.
//
// A handler with no grant sends nothing, and neither does one whose grant
// does not cover the request: both are 403 capability_denied, and nothing
// leaves the peer. A uri that names this peer is refused: own code reaches
// its own peer through its OwnCode index, never through here.
//
// This is the only road from ext/ to another peer that does not start at a
// dispatch: peer.RemoteExecute sends under the session's authority with no
// gate, and ext/ never calls it (cmd/internal/hygiene
// TestExtNeverSendsAroundTheOutboundGate).
func (d *Dispatcher) OwnCodeRemoteExecute(ctx context.Context, pattern, uri, operation string, params entity.Entity, resource *types.ResourceTarget, presented entity.Entity, chain []entity.Entity) (*handler.Response, error) {
	if _, err := capability.DispatchPath(uri, d.LocalPeerID); err != nil {
		return handler.NewErrorResponse(400, "invalid_path", "own-code send to "+uri+" is not a valid address (§1.4 dispatch_path): "+err.Error())
	}
	if !isRemoteURI(uri, d.LocalPeerID) {
		return handler.NewErrorResponse(400, "invalid_request", "own-code send to "+uri+": the uri names this peer; own code writes here through its own index")
	}
	if d.RemoteExecute == nil {
		return handler.NewErrorResponse(503, "service_unavailable", "remote execute not available")
	}
	if refused := d.openOnlyRefusal(ctx, uri); refused != nil {
		return refused, nil
	}
	grant := handler.OwnCodeContext(d.Store, d.LocationIndex, d.LocalPeerID, d.LocalIdentityHash, pattern).HandlerGrant
	if code, msg, ok := d.authorizeOutboundSubdispatch(uri, operation, resource, presented, chain, grant); !ok {
		d.debugf("own-code send by %s to %s refused: %s: %s", pattern, uri, code, msg)
		return handler.NewErrorResponse(403, code, msg)
	}
	var async []*AsyncDelivery
	if presented.Type != "" || len(chain) > 0 {
		ad := &AsyncDelivery{}
		if presented.Type != "" {
			tok := presented
			ad.CapabilityOverride = &tok
		}
		if len(chain) > 0 {
			ad.Extras = make(map[hash.Hash]entity.Entity, len(chain))
			for _, e := range chain {
				ad.Extras[e.ContentHash] = e
			}
		}
		async = append(async, ad)
	}
	return d.RemoteExecute(ctx, uri, operation, params, resource, async...)
}
